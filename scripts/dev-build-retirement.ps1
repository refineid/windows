# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# A path can name a different file after closing an exclusive stream.
# Keep the verified files open and request deletion on those same handles.
if (!('RefineID.BuildRetirement' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RefineID {
    public sealed class BuildRetirement : IDisposable {
        private const uint GenericRead = 0x80000000, DeleteAccess = 0x10000;
        private const uint OpenExisting = 3, OpenReparsePoint = 0x00200000, BackupSemantics = 0x02000000;
        private const int FileDispositionInfo = 4;
        private readonly List<FileStream> files = new();
        private readonly Dictionary<string, SafeFileHandle> directories = new(StringComparer.OrdinalIgnoreCase);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, FileShare share,
            IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle file, int kind,
            ref byte disposition, int size);

        // Hold ancestors top-down without delete sharing. A junction switch
        // must not redirect a later open, even to a byte-identical copy.
        private SafeFileHandle Acquire(string path, bool directory) {
            if (directories.Count > 0 && !directories.ContainsKey(Path.GetDirectoryName(path)))
                throw new IOException("Unexpected parent.");
            var handle = CreateFile(path, GenericRead | DeleteAccess,
                directory ? FileShare.Read : FileShare.None, IntPtr.Zero, OpenExisting,
                directory ? OpenReparsePoint | BackupSemantics : OpenReparsePoint, IntPtr.Zero);
            try {
                if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                var kind = File.GetAttributes(handle) & (FileAttributes.Directory | FileAttributes.ReparsePoint);
                if (kind != (directory ? FileAttributes.Directory : 0)) throw new IOException("Unexpected entry.");
                return handle;
            } catch { handle.Dispose(); throw; }
        }

        public void HoldDirectory(string path) => directories.Add(path, Acquire(path, true));

        public FileStream Open(string path) {
            var handle = Acquire(path, false);
            try {
                var stream = new FileStream(handle, FileAccess.Read);
                files.Add(stream);
                return stream;
            } catch { handle.Dispose(); throw; }
        }

        private static bool Disposition(SafeFileHandle file, byte remove) =>
            SetFileInformationByHandle(file, FileDispositionInfo, ref remove, sizeof(byte));

        public void Commit(string log) {
            for (int i = 0; i < files.Count; i++) {
                if (Disposition(files[i].SafeFileHandle, 1)) continue;
                var error = new Win32Exception(Marshal.GetLastWin32Error());
                bool undone = true;
                while (i > 0) undone &= Disposition(files[--i].SafeFileHandle, 0);
                if (!undone) throw new InvalidOperationException("Incomplete rollback.");
                throw error;
            }
            foreach (var file in files) file.Dispose();

            // Remove empty directories only. Keep the cache and any log.
            foreach (var dir in directories.OrderByDescending(item => item.Key.Length)) {
                if (!directories.ContainsKey(Path.GetDirectoryName(dir.Key))) continue;
                var remaining = Directory.GetFileSystemEntries(dir.Key);
                if (remaining.Length == 0 ? !Disposition(dir.Value, 1)
                    : remaining.Length != 1 || remaining[0] != log)
                    throw new InvalidOperationException("Incomplete directory cleanup.");
                dir.Value.Dispose();
            }
        }

        public void Dispose() {
            foreach (var file in files) file.Dispose();
            foreach (var dir in directories.Values) dir.Dispose();
        }
    }
}
'@
}
