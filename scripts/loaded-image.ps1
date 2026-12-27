# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#requires -Version 7.3
# Module.FileName can still be the original path after MSI renames a loaded
# image. Ask Windows which file backs the mapping, without reading memory.
if (!('RefineID.LoadedImage' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace RefineID {
    public static class LoadedImage {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeProcessHandle OpenProcess(int access, bool inherit, int id);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int K32GetMappedFileName(SafeProcessHandle process,
            IntPtr address, StringBuilder name, int capacity);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int GetFinalPathNameByHandle(SafeFileHandle file,
            StringBuilder name, int capacity, int flags);

        public static bool Matches(int id, IntPtr address, string path) {
            const int ProcessQueryInformation = 0x0400;
            const int VolumeNameNt = 2;
            using var process = OpenProcess(ProcessQueryInformation, false, id);
            if (process.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            using var file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            int size = GetFinalPathNameByHandle(file, null, 0, VolumeNameNt);
            if (size == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            var disk = new StringBuilder(size);
            // Leave room beyond the expected path so truncating a longer
            // rollback name cannot make its prefix look like a match.
            var mapped = new StringBuilder(size + 1);
            int length = GetFinalPathNameByHandle(file, disk, size, VolumeNameNt);
            int count = K32GetMappedFileName(process, address, mapped, mapped.Capacity);
            if (count == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            return length > 0 && length < size && count < mapped.Capacity - 1 && count == length &&
                string.Equals(mapped.ToString(), disk.ToString(), StringComparison.OrdinalIgnoreCase);
        }
    }
}
'@
}
