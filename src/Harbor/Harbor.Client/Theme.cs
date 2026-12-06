/*
 * Copyright (c) 2026 Harbor
 *
 * This file is part of Harbor, a GPL-3.0 derivative of ProtonVPN.
 *
 * Harbor is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Harbor is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

namespace Harbor.Client;

internal static class Theme
{
    public static readonly Color Background = Color.FromArgb(10, 16, 28);
    public static readonly Color Surface = Color.FromArgb(18, 28, 46);
    public static readonly Color SurfaceHover = Color.FromArgb(26, 39, 62);
    public static readonly Color Border = Color.FromArgb(33, 48, 73);
    public static readonly Color Text = Color.FromArgb(232, 238, 248);
    public static readonly Color Muted = Color.FromArgb(141, 160, 189);
    public static readonly Color Accent = Color.FromArgb(47, 211, 180);
    public static readonly Color AccentPressed = Color.FromArgb(38, 184, 157);
    public static readonly Color OnAccent = Color.FromArgb(7, 24, 28);
    public static readonly Color Warning = Color.FromArgb(242, 184, 75);
    public static readonly Color Danger = Color.FromArgb(255, 107, 107);

    public static readonly Font Title = new("Segoe UI Semibold", 19F);
    public static readonly Font Heading = new("Segoe UI Semibold", 16F);
    public static readonly Font Body = new("Segoe UI", 9.5F);
    public static readonly Font Caption = new("Segoe UI", 8.5F);
    public static readonly Font ButtonFont = new("Segoe UI Semibold", 10F);
    public static readonly Font Value = new("Segoe UI Semibold", 11.5F);
}
