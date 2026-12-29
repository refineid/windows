// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Runtime.InteropServices;
using System.Security.Cryptography;

internal sealed class TravelPixels : IDisposable
{
    internal int Width { get; private set; }
    internal int Height { get; private set; }
    internal byte[] Pixels { get; private set; } = [];

    internal bool Copy(int width, int height, ReadOnlySpan<byte> pixels)
    {
        const int MaxAxis = 4096;
        const int BgraBytes = 4;
        if (
            width is < 1 or > MaxAxis
            || height is < 1 or > MaxAxis
            || pixels.Length != width * height * BgraBytes
            || this.Pixels.Length != 0
        )
        {
            return false;
        }
        this.Width = width;
        this.Height = height;
        this.Pixels = pixels.ToArray();
        return true;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(this.Pixels);
        this.Pixels = [];
    }
}

internal static partial class NativeRappService
{
    [LibraryImport(Library, EntryPoint = "refineid_rapp_cancel_travel")]
    internal static partial void CancelTravel(ulong handle, ulong ticket);

    [LibraryImport(Library, EntryPoint = "refineid_rapp_read_travel")]
    private static unsafe partial nint ReadTravelNative(
        ulong handle,
        ulong ticket,
        byte part,
        nint context,
        delegate* unmanaged<nint, uint, uint, byte*, nuint, byte> receive
    );

    [UnmanagedCallersOnly]
    private static unsafe byte ReceivePixels(
        nint context,
        uint width,
        uint height,
        byte* pixels,
        nuint length
    )
    {
        // The native span is valid only for this call. No managed exception
        // may unwind through the native requester.
        try
        {
            return
                context != 0
                && pixels != null
                && GCHandle.FromIntPtr(context).Target is TravelPixels result
                && result.Copy(
                    checked((int)width),
                    checked((int)height),
                    new ReadOnlySpan<byte>(pixels, checked((int)length))
                )
                ? (byte)1
                : (byte)0;
        }
        catch (Exception error)
            when (error
                    is OverflowException
                        or OutOfMemoryException
                        or ArgumentException
                        or InvalidOperationException
            )
        {
            return 0;
        }
    }

    internal static unsafe TravelDisclosure ReadTravel(
        ulong handle,
        ulong ticket,
        TravelPart part,
        TravelPixels result
    )
    {
        var context = GCHandle.Alloc(result);
        try
        {
            var disclosure = Invoke(
                () =>
                    ReadTravelNative(
                        handle,
                        ticket,
                        (byte)part,
                        GCHandle.ToIntPtr(context),
                        &ReceivePixels
                    ),
                RappJsonContext.Default.NativeEnvelopeTravelDisclosure
            );
            if (
                (part == TravelPart.Details) != disclosure.HasDetails
                || (part == TravelPart.Details && result.Pixels.Length != 0)
                || (part == TravelPart.Portrait && result.Pixels.Length == 0)
            )
            {
                throw Refused("travel_failed", "Unexpected travel document response.");
            }
            return disclosure;
        }
        finally
        {
            context.Free();
        }
    }
}
