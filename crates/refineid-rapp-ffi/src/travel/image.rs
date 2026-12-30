// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Decode the selected disclosure in memory. An encoding prefix alone is
//! insufficient. RAPP §9.4 limits each axis before allocating the raster.

use hayro_jpeg2000::{DecodeSettings, DecoderContext, Image};
use refineid_emrtd::preview::{Bgra, Preview};
use zeroize::Zeroizing;
use zune_jpeg::{
    JpegDecoder,
    zune_core::{bytestream::ZCursor, colorspace::ColorSpace, options::DecoderOptions},
};

// The RAPP receiver already checked the allowed encodings. Require the
// terminator of an unboxed stream even when the codec could recover it.
const JPEG_START: &[u8] = b"\xff\xd8\xff";
const CODESTREAM_START: &[u8] = b"\xff\x4f\xff\x51";
const END_OF_IMAGE: &[u8] = b"\xff\xd9";

const MAX_AXIS: usize = 4096;
const PIXEL_BYTES: usize = 4;
const GRAY: usize = 1;
const RGB: usize = 3;

struct Extent {
    width: u32,
    height: u32,
    pixels: usize,
}

impl Extent {
    fn new(width: usize, height: usize) -> Option<Self> {
        if !(1..=MAX_AXIS).contains(&width) || !(1..=MAX_AXIS).contains(&height) {
            return None;
        }
        Some(Self {
            width: width.try_into().ok()?,
            height: height.try_into().ok()?,
            pixels: width * height,
        })
    }
}

/// Apply a presentation mask to a disposable copy. The export source stays opaque.
///
/// # Safety
/// Caller lends exclusive access to `length` initialized BGRA bytes until return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn refineid_travel_preview(
    pixels: *mut Bgra,
    length: usize,
    width: usize,
    height: usize,
    part: u8,
    ink: u32,
) -> u8 {
    let Some(size) = Extent::new(width, height) else {
        return 0;
    };
    if pixels.is_null() || size.pixels * size_of::<Bgra>() != length {
        return 0;
    }
    u8::from(
        std::panic::catch_unwind(|| {
            // SAFETY: Bgra has byte alignment and four u8 fields. The caller
            // supplies a writable, exact-sized, exclusively borrowed raster.
            let data = unsafe { std::slice::from_raw_parts_mut(pixels, size.pixels) };
            let Some(preview) = Preview::new(data, width, height) else {
                return false;
            };
            match part {
                b'P' => preview.portrait(),
                b'S' => {
                    let [blue, green, red, alpha] = ink.to_le_bytes();
                    preview.signature(Bgra {
                        blue,
                        green,
                        red,
                        alpha,
                    });
                }
                _ => return false,
            }
            true
        })
        .unwrap_or(false),
    )
}

/// A complete opaque bitmap. Neither partial pixels nor the original
/// compressed data can be handed to the native image loader.
pub(super) struct Raster {
    size: Extent,
    pixels: Zeroizing<Vec<u8>>,
}

impl Raster {
    pub(super) const fn width(&self) -> u32 {
        self.size.width
    }
    pub(super) const fn height(&self) -> u32 {
        self.size.height
    }
    pub(super) fn bgra(&self) -> &[u8] {
        &self.pixels
    }

    pub(super) fn decode(encoded: &[u8]) -> Option<Self> {
        let jpeg = encoded.starts_with(JPEG_START);
        if (jpeg || encoded.starts_with(CODESTREAM_START)) && !encoded.ends_with(END_OF_IMAGE) {
            return None;
        }
        if jpeg {
            Self::jpeg(encoded)
        } else {
            Self::jpeg2000(encoded)
        }
    }

    fn jpeg(encoded: &[u8]) -> Option<Self> {
        let options = DecoderOptions::default()
            .set_strict_mode(true)
            .set_max_width(MAX_AXIS)
            .set_max_height(MAX_AXIS)
            .jpeg_set_out_colorspace(ColorSpace::RGB);
        let mut decoder = JpegDecoder::new_with_options(ZCursor::new(encoded), options);
        decoder.decode_headers().ok()?;
        let (width, height) = decoder.dimensions()?;
        let size = Extent::new(width, height)?;
        let bytes = size.pixels * RGB;
        if decoder.output_colorspace()? != ColorSpace::RGB || decoder.output_buffer_size()? != bytes
        {
            return None;
        }
        let mut samples = Zeroizing::new(vec![0; bytes]);
        decoder.decode_into(&mut samples).ok()?;
        Self::expand(size, RGB, &samples)
    }

    fn jpeg2000(encoded: &[u8]) -> Option<Self> {
        let image = Image::new(
            encoded,
            &DecodeSettings {
                strict: true,
                resolve_palette_indices: false,
                ..DecodeSettings::default()
            },
        )
        .ok()?;
        let size = Extent::new(
            image.width().try_into().ok()?,
            image.height().try_into().ok()?,
        )?;
        let colors = usize::from(image.color_space().num_channels());
        if !matches!(colors, GRAY | RGB) {
            return None;
        }
        let channels = colors + usize::from(image.has_alpha());
        let mut context = DecoderContext::default();
        let decoded = image.decode(&mut context).ok()?;
        if decoded.components().len() != channels
            || decoded
                .components()
                .iter()
                .any(|plane| plane.samples().len() != size.pixels)
        {
            return None;
        }
        let mut samples = Zeroizing::new(vec![0; size.pixels * channels]);
        decoded.store_u8_into(&mut samples).ok()?;
        Self::expand(size, channels, &samples)
    }

    fn expand(size: Extent, channels: usize, samples: &[u8]) -> Option<Self> {
        // Flatten a JP2 opacity plane onto white paper. In particular a
        // black signature stays readable in both WinUI themes.
        fn on_paper(channel: u8, opacity: u8) -> Option<u8> {
            let ink = u16::from(u8::MAX - channel) * u16::from(opacity);
            Some(u8::MAX - u8::try_from(ink / u16::from(u8::MAX)).ok()?)
        }
        let mut pixels = Zeroizing::new(Vec::with_capacity(size.pixels * PIXEL_BYTES));
        for sample in samples.chunks_exact(channels) {
            pixels.extend_from_slice(&match *sample {
                [luma] => [luma, luma, luma, u8::MAX],
                [luma, opacity] => {
                    let level = on_paper(luma, opacity)?;
                    [level, level, level, u8::MAX]
                }
                [red, green, blue] => [blue, green, red, u8::MAX],
                [red, green, blue, opacity] => [
                    on_paper(blue, opacity)?,
                    on_paper(green, opacity)?,
                    on_paper(red, opacity)?,
                    u8::MAX,
                ],
                _ => return None,
            });
        }
        Some(Self { size, pixels })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preview_takes_only_a_complete_image_copy() {
        let mut white = Bgra {
            blue: u8::MAX,
            green: u8::MAX,
            red: u8::MAX,
            alpha: u8::MAX,
        };
        let mut apply = |length, part| {
            // SAFETY: this is one initialized exclusively held BGRA pixel.
            unsafe { refineid_travel_preview(&raw mut white, length, 1, 1, part, u32::MAX) }
        };
        assert_eq!(apply(PIXEL_BYTES - 1, b'S'), 0);
        assert_eq!(apply(PIXEL_BYTES, b'D'), 0);
        assert_eq!(apply(PIXEL_BYTES, b'S'), 1);
        assert_eq!(white.alpha, 0);
    }

    #[test]
    fn both_dimensions_are_bounded_before_allocating() {
        for invalid in [0, MAX_AXIS + 1, usize::MAX] {
            assert!(Extent::new(invalid, MAX_AXIS).is_none());
            assert!(Extent::new(MAX_AXIS, invalid).is_none());
        }
        assert!(Extent::new(MAX_AXIS, MAX_AXIS).is_some());
    }

    #[test]
    fn tiny_color_and_monochrome_documents_decode_to_opaque_bgra() {
        // Two solid pixels per test image. JPEG loses one level of red.
        const WIDTH: usize = 2;
        const LUMA: u8 = 36;
        const BACKGROUND: u8 = 127; // 128/255 opacity over white
        const MONO: [u8; PIXEL_BYTES] = [LUMA, LUMA, LUMA, u8::MAX];
        for (encoded, expected) in [
            (
                include_bytes!("../../tests/pixels/red.jpg").as_slice(),
                [0, 0, u8::MAX - 1, u8::MAX],
            ),
            (
                include_bytes!("../../tests/pixels/gray.jpg").as_slice(),
                MONO,
            ),
            (
                include_bytes!("../../tests/pixels/red.jp2").as_slice(),
                [0, 0, u8::MAX, u8::MAX],
            ),
            (
                include_bytes!("../../tests/pixels/alpha.jp2").as_slice(),
                [BACKGROUND, BACKGROUND, u8::MAX, u8::MAX],
            ),
            (
                include_bytes!("../../tests/pixels/gray.j2k").as_slice(),
                MONO,
            ),
        ] {
            let image = Raster::decode(encoded).expect("complete");
            assert_eq!(usize::try_from(image.width()).ok(), Some(WIDTH));
            assert_eq!(image.height(), 1);
            assert_eq!(image.bgra(), expected.repeat(WIDTH));
            // A prefix, a partial header and an incomplete codestream
            // must all fail before the UI can obtain any pixels.
            for len in 0..encoded.len() {
                assert!(Raster::decode(&encoded[..len]).is_none());
            }
        }
    }
}
