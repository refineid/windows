// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID.Contract.Tests;

using Xunit;

public sealed class PendingPdfTests : IDisposable
{
    private const string Name = "Two words-signed-2026-12-27T16-55-13Z.pdf";
    private readonly DirectoryInfo source = Directory.CreateTempSubdirectory();
    private readonly PdfStagingFolder stage = new();
    private readonly string original;
    private readonly string signed;

    public PendingPdfTests()
    {
        this.original = Path.Combine(this.source.FullName, "Two words.pdf");
        this.signed = Path.Combine(this.stage.Location, Name);
        File.WriteAllText(this.original, "original");
        File.WriteAllText(this.signed, "finished");
    }

    private PendingPdf Open() =>
        new(this.stage, this.original, this.signed, new FileInfo(this.signed).Length);

    [Fact]
    public async Task Cancel_discards_the_signature_and_leaves_the_queue_source_alone()
    {
        using (var pending = this.Open())
        {
            string? answer = await pending.SaveAsAsync(
                suggested =>
                {
                    Assert.Equal(Path.Combine(this.source.FullName, Name), suggested);
                    Assert.False(File.Exists(suggested));
                    return Task.FromResult<string?>(null);
                },
                _ => throw new InvalidOperationException()
            );
            Assert.Null(answer);
        }
        Assert.False(File.Exists(this.signed));
        Assert.Equal("original", File.ReadAllText(this.original));
        Assert.Single(this.source.EnumerateFiles());
    }

    [Fact]
    public async Task Accepting_the_default_uses_the_timestamp_supplied_by_core()
    {
        using var pending = this.Open();
        var saved = await pending.SaveAsAsync(
            name => Task.FromResult<string?>(name),
            _ => throw new InvalidOperationException()
        );
        Assert.Equal(Path.Combine(this.source.FullName, Name), saved);
        Assert.Equal("finished", File.ReadAllText(saved!));
    }

    [Fact]
    public async Task Failed_choices_retry_the_same_signature_and_do_not_replace_any_file()
    {
        using var pending = this.Open();
        string taken = Path.Combine(this.source.FullName, Name);
        string renamed = Path.Combine(this.source.CreateSubdirectory("other").FullName, "Töö.PDF");
        string missing = Path.Combine(this.source.FullName, "missing", "out.pdf");
        string wrong = Path.ChangeExtension(renamed, "txt");
        File.WriteAllText(taken, "earlier");
        Queue<string> choices = new([this.original, taken, missing, wrong, renamed]);
        List<string> prompts = [];
        List<bool> failures = [];
        var saved = await pending.SaveAsAsync(
            proposed =>
            {
                prompts.Add(proposed);
                return Task.FromResult<string?>(choices.Dequeue());
            },
            exists =>
            {
                failures.Add(exists);
                return Task.CompletedTask;
            }
        );
        Assert.Equal([true, true, false, false], failures);
        Assert.Equal([taken, this.original, taken, missing, missing], prompts);
        Assert.Equal(renamed, saved);
        Assert.Equal("finished", File.ReadAllText(renamed));
        Assert.Equal("original", File.ReadAllText(this.original));
        Assert.Equal("earlier", File.ReadAllText(taken));
        Assert.False(File.Exists(wrong));
        Assert.Equal(
            new[] { this.original, taken }.Order(),
            this.source.EnumerateFiles().Select(file => file.FullName).Order()
        );
    }

    [Fact]
    public void Refuse_unrelated_or_incomplete_native_output()
    {
        Assert.Throws<InvalidDataException>(() =>
            new PendingPdf(
                this.stage,
                this.original,
                this.original,
                new FileInfo(this.original).Length
            )
        );
        Assert.Throws<InvalidDataException>(() =>
            new PendingPdf(
                this.stage,
                this.original,
                this.signed,
                new FileInfo(this.signed).Length + 1
            )
        );
        Assert.Equal("original", File.ReadAllText(this.original));
    }

    [Fact]
    public void Disposing_a_pending_signature_cannot_delete_a_save_in_the_same_directory()
    {
        string saved = Path.Combine(this.stage.Location, "selected.pdf");
        using (var pending = this.Open())
        {
            // The picker can reach the same directory through a different alias.
            File.WriteAllText(saved, "chosen");
        }
        Assert.Equal("chosen", File.ReadAllText(saved));
        Assert.False(File.Exists(this.signed));
        File.Delete(saved);
        Directory.Delete(this.stage.Location);
    }

    [Fact]
    public void Concurrent_read_only_scan_does_not_prevent_handoff()
    {
        using (
            var scan = File.Open(
                this.signed,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read | FileShare.Delete
            )
        )
        {
            using var pending = this.Open();
            Assert.Equal(this.original, pending.Source);
        }
        Assert.False(File.Exists(this.signed));
        if (Directory.Exists(this.stage.Location))
        {
            Directory.Delete(this.stage.Location);
        }
    }

    public void Dispose()
    {
        this.stage.Dispose();
        this.source.Delete(recursive: true);
    }
}
