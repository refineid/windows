// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

// Only the worker disposes the pixels. The foreground can withdraw the
// request while the card exchange is in progress.
internal sealed class LocalTravelRead : IDisposable
{
    private volatile bool cancelled;
    internal TravelPixels Portrait { get; } = new();
    internal TravelPixels Signature { get; } = new();
    internal bool Live => !this.cancelled;

    internal void Cancel() => this.cancelled = true;

    public void Dispose()
    {
        this.Cancel();
        this.Portrait.Dispose();
        this.Signature.Dispose();
    }
}

internal static partial class NativeRappService
{
    [LibraryImport(Library, EntryPoint = "refineid_local_travel_clear")]
    internal static partial void ClearLocalTravel();

    [LibraryImport(Library, EntryPoint = "refineid_local_travel_monitor")]
    internal static partial byte MonitorLocalTravel();

    [LibraryImport(Library, EntryPoint = "refineid_travel_preview")]
    internal static partial byte Preview(
        [In, Out] byte[] image,
        nuint length,
        nuint width,
        nuint height,
        byte part,
        uint ink
    );

    [LibraryImport(Library, EntryPoint = "refineid_local_travel_current")]
    private static partial byte LocalCurrentNative(byte[] reader, nuint length, uint events);

    [LibraryImport(Library, EntryPoint = "refineid_local_travel_read")]
    private static unsafe partial nint LocalReadNative(
        byte[] reader,
        nuint length,
        uint events,
        byte[] serial,
        nuint serialLength,
        byte[] digits,
        nuint size,
        nint context,
        delegate* unmanaged<nint, byte, uint, uint, byte*, nuint, byte> receive
    );

    internal static bool LocalCurrent(LocalTravelSource source)
    {
        byte[] reader = Encoding.UTF8.GetBytes(source.Reader);
        return LocalCurrentNative(reader, (nuint)reader.Length, source.Events) != 0;
    }

    [UnmanagedCallersOnly]
    private static unsafe byte ReceiveLocal(
        nint context,
        byte part,
        uint width,
        uint height,
        byte* pixels,
        nuint length
    )
    {
        try
        {
            if (GCHandle.FromIntPtr(context).Target is not LocalTravelRead read || !read.Live)
            {
                return 0;
            }
            if (part == 0)
            {
                return 1;
            }
            var image = (TravelPart)part switch
            {
                TravelPart.Portrait => read.Portrait,
                TravelPart.Signature => read.Signature,
                _ => null,
            };
            return
                pixels != null
                && image is not null
                && image.Copy(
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

    internal static unsafe TravelDisclosure ReadLocalTravel(
        LocalTravelSource source,
        byte[] digits,
        LocalTravelRead read
    )
    {
        byte[] reader = Encoding.UTF8.GetBytes(source.Reader);
        byte[] serial = Encoding.UTF8.GetBytes(source.Serial);
        var context = GCHandle.Alloc(read);
        try
        {
            var fields = Invoke(
                () =>
                    LocalReadNative(
                        reader,
                        (nuint)reader.Length,
                        source.Events,
                        serial,
                        (nuint)serial.Length,
                        digits,
                        (nuint)digits.Length,
                        GCHandle.ToIntPtr(context),
                        &ReceiveLocal
                    ),
                RappJsonContext.Default.NativeEnvelopeTravelDisclosure
            );
            if (
                !fields.HasDetails
                || fields.Kind != TravelKind.IdentityCard
                || fields.SignatureAvailable != (read.Signature.Pixels.Length > 0)
                || read.Portrait.Pixels.Length == 0
            )
            {
                throw Refused("travel_failed", "Incomplete identity card.");
            }
            return fields;
        }
        finally
        {
            context.Free();
            CryptographicOperations.ZeroMemory(serial);
        }
    }
}
