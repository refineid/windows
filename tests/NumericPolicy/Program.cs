// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

static bool Named(LiteralExpressionSyntax literal)
{
    foreach (var node in literal.Ancestors())
    {
        switch (node)
        {
            // xUnit data rows bind directly to named test parameters.
            case AttributeSyntax attribute when attribute.Name.ToString() == "InlineData":
            case EnumMemberDeclarationSyntax:
                return true;
            case LocalDeclarationStatementSyntax local:
                return local.Modifiers.Any(SyntaxKind.ConstKeyword);
            case FieldDeclarationSyntax field:
                return field.Modifiers.Any(SyntaxKind.ConstKeyword)
                    || (
                        field.Modifiers.Any(SyntaxKind.StaticKeyword)
                        && field.Modifiers.Any(SyntaxKind.ReadOnlyKeyword)
                    );
            case InvocationExpressionSyntax call
                when call.Expression.ToString()
                    is not (
                        "TimeSpan.FromSeconds"
                        or "TimeSpan.FromMilliseconds"
                        or "TimeSpan.FromMinutes"
                        or "TimeSpan.FromDays"
                        or "Color.FromArgb"
                    ):
            case BinaryExpressionSyntax binary
                when !(
                    binary.IsKind(SyntaxKind.MultiplyExpression)
                    || binary.IsKind(SyntaxKind.AddExpression)
                    || binary.IsKind(SyntaxKind.SubtractExpression)
                ):
            case AssignmentExpressionSyntax
            or StatementSyntax
            or AnonymousFunctionExpressionSyntax
            or SwitchExpressionSyntax
            or ConditionalExpressionSyntax:
                return false;
        }
    }
    return false;
}

static IEnumerable<string> Check(string path, string text, string[] symbols)
{
    var options = new CSharpParseOptions(preprocessorSymbols: symbols);
    var root = CSharpSyntaxTree.ParseText(text, options).GetRoot();
    foreach (var error in root.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error))
        yield return $"{path}: C# parse error {error.Id}";
    foreach (var literal in root.DescendantNodes().OfType<LiteralExpressionSyntax>())
    {
        if (
            !literal.IsKind(SyntaxKind.NumericLiteralExpression)
            || Convert.ToDouble(literal.Token.Value) is 0 or 1
            || Named(literal)
        )
            continue;

        int line = literal.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
        yield return $"{path}:{line}: derive the quantity or define its domain meaning";
    }
}

const string Probe = """
    class Example {
        const int Limit = 42;
        string label = "45"; // sleep(99)
        bool Check(int value) => value < 0xff;
        void Poll() => Task.Delay(1500);
        static readonly Options Settings = new() { Delay = 5000 };
        static readonly Task Pending = Task.Delay(750);
        static readonly bool Ready = counter > 37;
        #if DEBUG && !WINDOWS && NET10_0
        int Portable() => 417;
        #endif
        #if REFINEID_STORE && TEST_DRIVER_APPROVAL
        int Approval() => 894;
        #endif
        #if WINDOWS && !DEBUG && !REFINEID_STORE
        int Window() => 780;
        #endif
    }
    """;
var files = JsonSerializer.Deserialize<Dictionary<string, string>>(Console.In.ReadToEnd())!;
string[][] configurations =
[
    [],
    ["DEBUG"],
    ["REFINEID_STORE"],
    ["DEBUG", "REFINEID_STORE"],
    ["REFINEID_STORE", "TEST_DRIVER_APPROVAL"],
    ["DEBUG", "REFINEID_STORE", "TEST_DRIVER_APPROVAL"],
];
string[][] platforms =
[
    ["NET10_0", "NET10_0_OR_GREATER"],
    ["NET10_0", "NET10_0_OR_GREATER", "WINDOWS", "WINDOWS10_0_26100_0_OR_GREATER"],
];
var builds = configurations
    .SelectMany(config => platforms.Select(platform => config.Concat(platform).ToArray()))
    .ToArray();
const int ExpectedFindings = 8;
var probe = builds.SelectMany(symbols => Check("probe.cs", Probe, symbols)).Distinct().ToList();
if (
    probe.Count != ExpectedFindings
    || probe.Any(message => message.Contains("1500", StringComparison.Ordinal))
)
    throw new InvalidOperationException("C# numeric policy self-test failed");

var findings = files
    .SelectMany(pair => builds.SelectMany(symbols => Check(pair.Key, pair.Value, symbols)))
    .Distinct()
    .ToList();
foreach (var finding in findings)
    Console.Error.WriteLine(finding);
return findings.Count == 0 ? 0 : 1;
