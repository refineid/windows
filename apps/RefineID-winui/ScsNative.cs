// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

internal enum ScsOperation : byte
{
    Handshake,
    Authenticate,
    Sign,
    Cms,
}

internal sealed record ScsRequest(
    string Origin,
    string Digest,
    PinSlot PinSlot,
    ScsOperation Operation,
    int PinCapacity
);

/// <summary>One Core transaction manager per listener. No credentials enter HTTP buffers.</summary>
internal sealed partial class ScsNative : SafeHandleZeroOrMinusOneIsInvalid
{
    private const string Library = "refineid_settings_ffi";

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct Consent
    {
        internal readonly nint Origin;
        internal readonly nint Digest;
        internal readonly nuint DigestLength;
        internal readonly PinSlot Slot;
        internal readonly ScsOperation Operation;
    }

    private enum Assembly : int
    {
        Invalid = -1,
        Incomplete,
        Complete,
    }

    private delegate void Output(nint source, nuint length);
    private delegate nuint Prompt(in Consent consent, nint target, nuint capacity);
    private delegate int CheckActive();

    [LibraryImport(Library, EntryPoint = "refineid_scs_port")]
    internal static partial ushort Port();

    [LibraryImport(Library, EntryPoint = "refineid_scs_open")]
    private static partial nint Open();

    [LibraryImport(Library, EntryPoint = "refineid_scs_close")]
    private static partial void CloseNative(nint manager);

    [LibraryImport(Library, EntryPoint = "refineid_scs_issue")]
    private static partial int IssueNative(
        [In] byte[] key,
        ushort length,
        Output leaf,
        Output root
    );

    [LibraryImport(Library, EntryPoint = "refineid_scs_dispatch")]
    private static partial Assembly DispatchNative(
        ScsNative manager,
        [In] byte[] input,
        nuint length,
        Prompt prompt,
        CheckActive active,
        Output output
    );

    internal ScsNative()
        : base(true)
    {
        this.SetHandle(Open());
        if (this.IsInvalid)
        {
            throw new InvalidOperationException();
        }
    }

    protected override bool ReleaseHandle()
    {
        CloseNative(this.handle);
        return true;
    }

    internal static (byte[] Leaf, byte[] Root) Issue(byte[] publicKey)
    {
        byte[]? leaf = null;
        byte[]? root = null;
        int result = IssueNative(
            publicKey,
            checked((ushort)publicKey.Length),
            (p, n) => leaf = Copy(p, n),
            (p, n) => root = Copy(p, n)
        );
        return result == 1 && leaf != null && root != null
            ? (leaf, root)
            : throw new CryptographicException();
    }

    // Exceptions must never unwind into the native dispatcher.
    [SuppressMessage(
        "Design",
        "CA1031",
        Justification = "Exceptions cannot unwind through native callbacks."
    )]
    private static byte[]? Copy(nint address, nuint size)
    {
        try
        {
            var bytes = new byte[checked((int)size)];
            Marshal.Copy(address, bytes, 0, bytes.Length);
            return bytes;
        }
        catch (Exception)
        {
            return null;
        }
    }

    [SuppressMessage(
        "Design",
        "CA1031",
        Justification = "Reject the operation if consent fails. Exceptions cannot unwind through native callbacks."
    )]
    internal byte[]? Dispatch(
        byte[] input,
        int length,
        Func<ScsRequest, CancellationToken, Task<byte[]?>> requestPin,
        CancellationToken token
    )
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, input.Length);
        byte[]? response = null;
        var state = DispatchNative(
            this,
            input,
            (nuint)length,
            Ask,
            () => token.IsCancellationRequested ? 0 : 1,
            (p, n) => response = Copy(p, n)
        );
        return state switch
        {
            Assembly.Incomplete => null,
            Assembly.Complete when response is not null => response,
            _ => throw new InvalidDataException(),
        };

        // This runs on the worker serving this connection. The UI never waits on the worker.
        nuint Ask(in Consent data, nint target, nuint capacity)
        {
            byte[]? pin = null;
            try
            {
                var origin = Marshal.PtrToStringUTF8(data.Origin);
                var digest = Copy(data.Digest, data.DigestLength);
                if (
                    origin is null
                    || digest is null
                    || token.IsCancellationRequested
                    || data.Slot is not (PinSlot.Pin1 or PinSlot.Pin2)
                    || !Enum.IsDefined(data.Operation)
                )
                {
                    return 0;
                }
                var request = new ScsRequest(
                    origin,
                    Convert.ToHexString(digest),
                    data.Slot,
                    data.Operation,
                    checked((int)capacity)
                );
                pin = requestPin(request, token).GetAwaiter().GetResult();
                if (pin is null || (nuint)pin.Length > capacity || token.IsCancellationRequested)
                {
                    return 0;
                }
                Marshal.Copy(pin, 0, target, pin.Length);
                return (nuint)pin.Length;
            }
            catch (Exception)
            {
                return 0;
            }
            finally
            {
                if (pin != null)
                {
                    CryptographicOperations.ZeroMemory(pin);
                }
            }
        }
    }
}
