// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

/// <summary>Vertical window bounds in desktop pixels.</summary>
internal readonly record struct VerificationLayout(int Top, int Height)
{
    internal static VerificationLayout? Fit(
        int top,
        int height,
        int workTop,
        int workHeight,
        double overflow,
        double scale
    )
    {
        if (overflow <= 0 || height >= workHeight)
        {
            return null;
        }

        // Cap before converting to pixels. A long batch stays scrollable.
        int extra = (int)Math.Min(workHeight - height, Math.Ceiling(overflow * scale));
        int taller = height + extra;
        return new(Math.Clamp(top, workTop, workTop + workHeight - taller), taller);
    }
}
