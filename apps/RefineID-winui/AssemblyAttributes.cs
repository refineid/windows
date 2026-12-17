// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.InteropServices;

// The RAPP bridge DLL ships beside the executable; resolve native libraries
// only from the safe default directory set, which includes the application
// directory and System32, rather than the ambient search path.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
