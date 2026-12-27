// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System.IO;

/// <summary>One signing operation owns its scratch folder, including incomplete writes.</summary>
internal sealed class PdfStagingFolder : IDisposable
{
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("RefineID-");

    internal string Location => this.folder.FullName;

    private bool handedOff;

    internal void HandOff() => this.handedOff = true;

    public void Dispose()
    {
        if (!this.handedOff)
        {
            this.CleanUp();
        }
    }

    internal void CleanUp()
    {
        try
        {
            // Before the picker opens, an interrupted native write can leave a partial PDF.
            // After handoff only the open handle owns its file. Never delete a user's save
            // even if the shell reached the staging folder through an alias.
            if (!this.handedOff)
            {
                foreach (FileInfo file in this.folder.EnumerateFiles("*.pdf"))
                {
                    file.Delete();
                }
            }
            this.folder.Delete();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            // A locked scratch file must not turn a completed save into a failed signature.
#if DEBUG && WINDOWS
            DevErrorLog.Report("PDF scratch cleanup failed", error.GetType().Name);
#endif
        }
    }
}

/// <summary>A completed PDF awaiting the user's choice. The name belongs to Core.</summary>
internal sealed class PendingPdf : IDisposable
{
    private readonly FileStream document;
    private readonly PdfStagingFolder folder;

    internal PendingPdf(PdfStagingFolder folder, string source, string stagedPath, long size)
    {
        string path = Path.GetFullPath(stagedPath);
        if (
            !string.Equals(
                Path.GetDirectoryName(path),
                folder.Location,
                StringComparison.OrdinalIgnoreCase
            )
            || !IsPdf(path)
            || size <= 0
        )
        {
            throw new InvalidDataException();
        }

        this.Source = source;
        this.SuggestedPath = Path.Combine(Path.GetDirectoryName(source)!, Path.GetFileName(path));
        this.document = new FileStream(
            path,
            new FileStreamOptions
            {
                Access = FileAccess.Read,
                Mode = FileMode.Open,
                Share = FileShare.Read,
                Options = FileOptions.Asynchronous | FileOptions.DeleteOnClose,
            }
        );
        if (this.document.Length != size)
        {
            this.document.Dispose();
            throw new InvalidDataException();
        }
        this.folder = folder;
        folder.HandOff();
    }

    internal bool Development { get; init; }
    internal string Source { get; }
    internal string SuggestedPath { get; }

    /// <summary>
    /// Retry placement of the same signature, never the card operation. Cancellation
    /// leaves the input in the queue. No existing file may be replaced.
    /// </summary>
    internal async Task<string?> SaveAsAsync(
        Func<string, Task<string?>> choose,
        Func<bool, Task> explain
    )
    {
        string suggested = this.SuggestedPath;
        while (await choose(suggested).ConfigureAwait(true) is string destination)
        {
            if (!Path.IsPathFullyQualified(destination) || !IsPdf(destination))
            {
                await explain(false).ConfigureAwait(true);
                continue;
            }

            suggested = destination;
            try
            {
                await this.SaveNewAsync(destination).ConfigureAwait(true);
                return destination;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                await explain(File.Exists(destination)).ConfigureAwait(true);
            }
        }

        return null;
    }

    public void Dispose()
    {
        this.document.Dispose();
        this.folder.CleanUp();
    }

    private static bool IsPdf(string path) =>
        string.Equals(Path.GetExtension(path), ".pdf", StringComparison.OrdinalIgnoreCase);

    private async Task SaveNewAsync(string destination)
    {
        if (File.Exists(destination))
        {
            throw new IOException();
        }

        string directory = Path.GetDirectoryName(destination)!;
        if (
            Path.GetFullPath(directory + Path.DirectorySeparatorChar)
                .StartsWith(
                    Path.GetDirectoryName(this.document.Name)! + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase
                )
        )
        {
            throw new IOException();
        }

        // Publish a complete file even when the destination is on another volume.
        // CreateNew and a non-replacing rename also protect aliases of the original.
        string temporary = Path.Combine(directory, Path.GetRandomFileName());
        FileStream output = new(
            temporary,
            new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.Asynchronous,
            }
        );
        try
        {
            using (output)
            {
                this.document.Position = 0;
                await this.document.CopyToAsync(output).ConfigureAwait(false);
            }
            File.Move(temporary, destination);
        }
        catch
        {
            try
            {
                File.Delete(temporary);
            }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException)
            {
                // Preserve the original save error.
            }
            throw;
        }
    }
}
