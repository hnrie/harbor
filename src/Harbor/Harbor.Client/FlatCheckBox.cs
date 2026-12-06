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

using System.Drawing.Drawing2D;

namespace Harbor.Client;

/// <summary>
/// A check box drawn in the Harbor palette. The native control always paints a
/// white box, which stands out on the dark surface.
/// </summary>
internal sealed class FlatCheckBox : CheckBox
{
    private const int BoxSize = 15;
    private const int BoxGap = 8;

    public FlatCheckBox()
    {
        SetStyle(
            ControlStyles.UserPaint |
            ControlStyles.AllPaintingInWmPaint |
            ControlStyles.OptimizedDoubleBuffer |
            ControlStyles.ResizeRedraw,
            true);

        AutoSize = false;
        Height = 20;
        ForeColor = Theme.Text;
        BackColor = Color.Transparent;
        Font = Theme.Body;
        Cursor = Cursors.Hand;
    }

    public override Size GetPreferredSize(Size proposedSize)
    {
        Size text = TextRenderer.MeasureText(Text, Font);

        return new Size(BoxSize + BoxGap + text.Width + 2, Math.Max(20, text.Height));
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        Graphics graphics = e.Graphics;
        graphics.SmoothingMode = SmoothingMode.AntiAlias;

        Color background = Parent?.BackColor ?? Theme.Background;
        graphics.Clear(background);

        Rectangle box = new(0, (Height - BoxSize) / 2, BoxSize - 1, BoxSize - 1);

        using (GraphicsPath path = RoundedRectangle(box, 4))
        using (SolidBrush fill = new(Checked ? Theme.Accent : Theme.SurfaceHover))
        using (Pen border = new(Checked ? Theme.Accent : Theme.Border))
        {
            graphics.FillPath(fill, path);
            graphics.DrawPath(border, path);
        }

        if (Checked)
        {
            using Pen tick = new(Theme.OnAccent, 1.8f)
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round,
            };

            float middle = Height / 2f;
            graphics.DrawLines(tick,
            [
                new PointF(3.5f, middle),
                new PointF(6.5f, middle + 3.2f),
                new PointF(11.5f, middle - 3.6f),
            ]);
        }

        Rectangle textBounds = new(BoxSize + BoxGap, 0, Width - BoxSize - BoxGap, Height);

        TextRenderer.DrawText(
            graphics,
            Text,
            Font,
            textBounds,
            Enabled ? ForeColor : Theme.Muted,
            TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);

        if (Focused)
        {
            ControlPaint.DrawFocusRectangle(graphics, textBounds, ForeColor, background);
        }
    }

    private static GraphicsPath RoundedRectangle(Rectangle bounds, int radius)
    {
        int diameter = radius * 2;
        GraphicsPath path = new();

        path.AddArc(bounds.X, bounds.Y, diameter, diameter, 180, 90);
        path.AddArc(bounds.Right - diameter, bounds.Y, diameter, diameter, 270, 90);
        path.AddArc(bounds.Right - diameter, bounds.Bottom - diameter, diameter, diameter, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - diameter, diameter, diameter, 90, 90);
        path.CloseFigure();

        return path;
    }
}
