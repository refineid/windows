// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

namespace RefineID;

using System;
using System.Runtime.InteropServices;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Graphics;
using WinRT.Interop;

/// <summary>The single window: a Mica-backed title bar over the main page.</summary>
internal sealed partial class MainWindow : Window
{
    /// <summary>Initial desktop window size in effective pixels.</summary>
    private static readonly SizeInt32 InitialSize = new(560, 480);

    /// <summary>
    /// Minimum window size in effective pixels for the card and document actions.
    /// </summary>
    private static readonly SizeInt32 MinimumSize = new(560, 400);

    private const uint WindowMessageGetMinMaxInfo = 0x0024;
    private const uint WindowMessageSessionChange = 0x02B1; // WM_WTSSESSION_CHANGE
    private const uint NotifyForThisSession = 0; // NOTIFY_FOR_THIS_SESSION
    private const uint SubclassId = 1;

    private readonly SubclassProc subclassProc;

    internal bool MonitorsSession { get; }
    internal event Action? SessionChanged;

    [StructLayout(LayoutKind.Sequential)]
    private struct Point2D
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MinMaxInfo
    {
        public Point2D Reserved;
        public Point2D MaxSize;
        public Point2D MaxPosition;
        public Point2D MinTrackSize;
        public Point2D MaxTrackSize;
    }

    private delegate IntPtr SubclassProc(
        IntPtr hWnd,
        uint uMsg,
        IntPtr wParam,
        IntPtr lParam,
        IntPtr uIdSubclass,
        uint dwRefData
    );

    [DllImport("comctl32.dll", SetLastError = true)]
    private static extern bool SetWindowSubclass(
        IntPtr hWnd,
        SubclassProc pfnSubclass,
        uint uIdSubclass,
        UIntPtr dwRefData
    );

    [DllImport("comctl32.dll")]
    private static extern IntPtr DefSubclassProc(
        IntPtr hWnd,
        uint uMsg,
        IntPtr wParam,
        IntPtr lParam
    );

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForSystem();

    [DllImport("wtsapi32.dll")]
    private static extern bool WTSRegisterSessionNotification(IntPtr window, uint flags);

    [DllImport("wtsapi32.dll")]
    private static extern bool WTSUnRegisterSessionNotification(IntPtr window);

    public MainWindow()
    {
        this.InitializeComponent();
        this.ExtendsContentIntoTitleBar = true;
        this.SetTitleBar(this.AppTitleBar);
        this.AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        this.AppTitleBar.Loaded += this.OnTitleBarLoaded;
        this.AppTitleBar.ActualThemeChanged += (_, _) => this.MatchCaptionTheme();
        this.MatchCaptionTheme();
#if DEBUG
        // A development build names its version on every page, in the
        // title bar; a release build's title bar carries the name alone.
        this.AppTitleBar.Subtitle = BuildVersionLabel();
#endif
        this.AppWindow.SetIcon("Assets/AppIcon.ico");
        this.ApplyInitialPlacement();
        this.Activated += this.OnFirstActivated;
        this.subclassProc = new SubclassProc(this.WindowSubclassProc);
        IntPtr hWnd = WindowNative.GetWindowHandle(this);
        if (
            hWnd != IntPtr.Zero
            && SetWindowSubclass(hWnd, this.subclassProc, SubclassId, UIntPtr.Zero)
            && WTSRegisterSessionNotification(hWnd, NotifyForThisSession)
        )
        {
            this.MonitorsSession = true;
            this.Closed += (_, _) => WTSUnRegisterSessionNotification(hWnd);
        }

        this.RootFrame.Navigated += this.OnNavigated;
        this.RootFrame.Navigate(typeof(MainPage));
        this.InitializeScs();
#if DEBUG
        Microsoft.UI.Xaml.Input.KeyboardAccelerator showErrors = new()
        {
            Key = Windows.System.VirtualKey.E,
            Modifiers =
                Windows.System.VirtualKeyModifiers.Control
                | Windows.System.VirtualKeyModifiers.Shift,
        };
        showErrors.Invoked += (sender, args) =>
        {
            args.Handled = true;
            DevErrorWindow.ShowWindow();
        };
        this.RootFrame.KeyboardAccelerators.Add(showErrors);
        this.Closed += (sender, args) => DevErrorWindow.Shutdown();
#endif
    }

#if DEBUG
    /// <summary>
    /// The stamped assembly version as the development title bar shows it:
    /// the day, then the time-of-day stamp in parentheses.
    /// </summary>
    private static string BuildVersionLabel()
    {
        Version? version = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version;
        return version is null
            ? string.Empty
            : $"{version.Major}.{version.Minor}.{version.Build} ({version.Revision})";
    }
#endif

    private void OnTitleBarLoaded(object sender, RoutedEventArgs args)
    {
        this.AppTitleBar.Loaded -= this.OnTitleBarLoaded;
        XamlRoot root = this.AppTitleBar.XamlRoot;
        root.Changed += (_, _) => this.AlignCaptionButtons(root);
        this.AlignCaptionButtons(root);
    }

    // WinUI 2.3 reserves RightInset pixels as XAML units. Give back only the
    // excess so the native RightHeader ends where the caption buttons start.
    private void AlignCaptionButtons(XamlRoot root)
    {
        double inset = this.AppWindow.TitleBar.RightInset;
        this.AppTitleBar.Margin = new Thickness(0, 0, inset / root.RasterizationScale - inset, 0);
    }

    // The system draws the caption buttons separately from the XAML title bar.
    private void MatchCaptionTheme() =>
        this.AppWindow.TitleBar.PreferredTheme = this.AppTitleBar.ActualTheme switch
        {
            ElementTheme.Light => TitleBarTheme.Light,
            ElementTheme.Dark => TitleBarTheme.Dark,
            _ => TitleBarTheme.UseDefaultAppMode,
        };

    /// <summary>The title bar shows Back exactly when there is a page to go back to.</summary>
    private void OnNavigated(object sender, NavigationEventArgs args)
    {
        this.AppTitleBar.IsBackButtonVisible = this.RootFrame.CanGoBack;
        this.AppTitleBar.IsBackButtonEnabled = this.RootFrame.CanGoBack;
    }

    private void AppTitleBar_BackRequested(TitleBar sender, object args)
    {
        if (this.RootFrame.CanGoBack)
        {
            this.RootFrame.GoBack();
        }
    }

    private bool placementApplied;

    private void ApplyInitialPlacement()
    {
        double scale = WindowScale(WindowNative.GetWindowHandle(this));
        this.AppWindow.Resize(
            new SizeInt32(
                (int)Math.Ceiling(InitialSize.Width * scale),
                (int)Math.Ceiling(InitialSize.Height * scale)
            )
        );
    }

    private void OnFirstActivated(object sender, WindowActivatedEventArgs args)
    {
        // Sizing requested before first activation can be dropped, so
        // re-apply once the window is shown. Runs exactly once.
        if (!this.placementApplied)
        {
            this.placementApplied = true;
            this.ApplyInitialPlacement();
        }

        this.Activated -= this.OnFirstActivated;
    }

    private static double WindowScale(IntPtr handle)
    {
        uint dpi = GetDpiForWindow(handle);
        if (dpi == 0)
        {
            dpi = GetDpiForSystem();
        }

        // Win32 USER_DEFAULT_SCREEN_DPI (winuser.h).
        const double LogicalDpi = 96.0;
        return dpi == 0 ? 1.0 : dpi / LogicalDpi;
    }

    private IntPtr WindowSubclassProc(
        IntPtr hWnd,
        uint uMsg,
        IntPtr wParam,
        IntPtr lParam,
        IntPtr uIdSubclass,
        uint dwRefData
    )
    {
        if (uMsg == WindowMessageSessionChange)
        {
            this.SessionChanged?.Invoke();
        }
        else if (uMsg == WindowMessageGetMinMaxInfo && lParam != IntPtr.Zero)
        {
            double scale = WindowScale(hWnd);
            MinMaxInfo info = Marshal.PtrToStructure<MinMaxInfo>(lParam);
            info.MinTrackSize = new Point2D
            {
                X = (int)Math.Ceiling(MinimumSize.Width * scale),
                Y = (int)Math.Ceiling(MinimumSize.Height * scale),
            };
            Marshal.StructureToPtr(info, lParam, false);
        }

        return DefSubclassProc(hWnd, uMsg, wParam, lParam);
    }
}
