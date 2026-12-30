// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Windows.Graphics.Capture;
using Windows.Graphics.DirectX;
using Windows.Graphics.DirectX.Direct3D11;
using Windows.Graphics.Imaging;
using WinRT;
using WinRT.Interop;

namespace StoreScreenshots;

internal static class WindowCapture
{
    private static readonly TimeSpan RenderDelay = TimeSpan.FromMilliseconds(300);
    private static readonly TimeSpan CaptureTimeout = TimeSpan.FromSeconds(10);

    // Windows.Graphics.Capture.Interop.h. Only ever target our own window.
    [
        ComImport,
        Guid("3628E81B-3CAC-4C60-B7F4-23CE0E0C3356"),
        InterfaceType(ComInterfaceType.InterfaceIsIUnknown)
    ]
    private interface IGraphicsCaptureItemInterop
    {
        nint CreateForWindow(nint hwnd, in Guid iid);
    }

    private static GraphicsCaptureItem Target(Window window)
    {
        var interop = GraphicsCaptureItem.As<IGraphicsCaptureItemInterop>();
        var item = interop.CreateForWindow(
            WindowNative.GetWindowHandle(window),
            new Guid("79c3f95b-31f7-4ec2-a464-632ef5d30760")
        );
        try
        {
            return GraphicsCaptureItem.FromAbi(item);
        }
        finally
        {
            Marshal.Release(item);
        }
    }

    [DllImport("d3d11.dll", ExactSpelling = true)]
    private static extern int D3D11CreateDevice(
        nint adapter,
        uint driverType,
        nint software,
        uint flags,
        nint levels,
        uint count,
        uint sdkVersion,
        out nint device,
        nint level,
        nint context
    );

    [DllImport("d3d11.dll", ExactSpelling = true)]
    private static extern int CreateDirect3D11DeviceFromDXGIDevice(nint dxgi, out nint device);

    private static IDirect3DDevice CreateDevice()
    {
        const uint hardware = 1,
            bgraSupport = 0x20,
            sdkVersion = 7; // d3d11.h
        var dxgiDevice = new Guid("54ec77fa-1377-44e6-8c32-88fd5f44c84c");
        Marshal.ThrowExceptionForHR(
            D3D11CreateDevice(0, hardware, 0, bgraSupport, 0, 0, sdkVersion, out nint native, 0, 0)
        );
        nint dxgi = 0,
            device = 0;
        try
        {
            Marshal.ThrowExceptionForHR(Marshal.QueryInterface(native, in dxgiDevice, out dxgi));
            Marshal.ThrowExceptionForHR(CreateDirect3D11DeviceFromDXGIDevice(dxgi, out device));
            return MarshalInterface<IDirect3DDevice>.FromAbi(device);
        }
        finally
        {
            if (device != 0)
                Marshal.Release(device);
            if (dxgi != 0)
                Marshal.Release(dxgi);
            Marshal.Release(native);
        }
    }

    // The Store's recommended minimum is the actual frame, excluding invisible resize borders.
    private static readonly Windows.Graphics.SizeInt32 Desktop = new(1366, 768);

    internal static async Task SizeAsync(Window window)
    {
        var app = window.AppWindow;
        app.Resize(Desktop);
        await Task.Delay(RenderDelay);
        var frame = Target(window).Size;
        app.Resize(
            new Windows.Graphics.SizeInt32(
                app.Size.Width + Desktop.Width - frame.Width,
                app.Size.Height + Desktop.Height - frame.Height
            )
        );
        await WaitForTransitionAsync();
    }

    // WinUI reports Loaded before the entrance transition has reached the compositor.
    // Wait only in the screenshot host, including when a modal has just opened.
    internal static Task WaitForTransitionAsync() => Task.Delay(TimeSpan.FromSeconds(1));

    internal static async Task SaveAsync(Window window, string outputPath)
    {
        var target = Target(window);
        using var device = CreateDevice();
        using var pool = Direct3D11CaptureFramePool.CreateFreeThreaded(
            device,
            DirectXPixelFormat.B8G8R8A8UIntNormalized,
            1,
            target.Size
        );
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pool.FrameArrived += (_, _) => ready.TrySetResult();
        using var session = pool.CreateCaptureSession(target);
        session.IsCursorCaptureEnabled = false;
        session.StartCapture();
        await ready.Task.WaitAsync(CaptureTimeout);
        using var frame =
            pool.TryGetNextFrame() ?? throw new InvalidOperationException("No captured frame.");
        using var bitmap = await SoftwareBitmap.CreateCopyFromSurfaceAsync(
            frame.Surface,
            BitmapAlphaMode.Ignore
        );
        if (
            bitmap.PixelWidth != Desktop.Width
            || bitmap.PixelHeight != Desktop.Height
            || frame.ContentSize.Width != Desktop.Width
            || frame.ContentSize.Height != Desktop.Height
        )
        {
            throw new InvalidOperationException("The captured frame changed size.");
        }
        using var file = File.Create(outputPath);
        using var stream = file.AsRandomAccessStream();
        var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, stream);
        encoder.SetSoftwareBitmap(bitmap);
        await encoder.FlushAsync();
    }
}
