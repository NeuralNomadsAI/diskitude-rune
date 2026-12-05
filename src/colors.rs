//! Palette: a dark background and pastel sectors colored by size along the rainbow.
//!
//! Rune's [`Color`] stores linear sRGB channels, so every sRGB hex/HSV color is decoded
//! through [`rune::color::srgb_decode`].

use rune::Color;
use rune::color::{srgb_decode, srgb_encode};

pub fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color {
        r: srgb_decode(r as f32 / 255.0),
        g: srgb_decode(g as f32 / 255.0),
        b: srgb_decode(b as f32 / 255.0),
        a: 1.0,
    }
}

pub fn bg() -> Color {
    rgb(0x1f, 0x20, 0x26)
}

pub fn panel() -> Color {
    rgb(0x27, 0x29, 0x31)
}

pub fn panel_hover() -> Color {
    rgb(0x32, 0x35, 0x40)
}

pub fn border() -> Color {
    rgb(0x36, 0x39, 0x45)
}

pub fn small() -> Color {
    rgb(0x55, 0x57, 0x61)
}

pub fn text() -> Color {
    rgb(0xec, 0xed, 0xf2)
}

pub fn text_weak() -> Color {
    rgb(0x9a, 0x9c, 0xa8)
}

pub fn accent() -> Color {
    rgb(0x7c, 0xa7, 0xff)
}

pub fn live() -> Color {
    rgb(0x4a, 0xd9, 0x8b)
}

pub fn warning() -> Color {
    rgb(0xf0, 0xa0, 0x6a)
}

pub fn danger() -> Color {
    rgb(0xe0, 0x5a, 0x5a)
}

/// Share of the current view that is pure red; anything bigger stays red.
pub const SHARE_RED: f32 = 0.30;
/// Share that is pure violet; anything smaller stays violet.
pub const SHARE_VIOLET: f32 = 0.001;
/// Rainbow from red (0°) to violet (270°).
const HUE_VIOLET: f32 = 270.0 / 360.0;

/// Position on the rainbow for a share of the view: 0 = red (big), 1 = violet (small).
/// Logarithmic, since sizes on a disk span many orders of magnitude.
pub fn rainbow_position(share: f32) -> f32 {
    let (hi, lo) = (SHARE_RED.log10(), SHARE_VIOLET.log10());
    ((hi - share.max(1e-12).log10()) / (hi - lo)).clamp(0.0, 1.0)
}

/// Pastel color for an item taking `share` (0..=1) of the current view, on ring `ring`
/// (0 = innermost; fractional while animating). Deeper rings are paler, files more muted.
pub fn sector(share: f32, ring: f32, is_dir: bool) -> Color {
    let hue = rainbow_position(share) * HUE_VIOLET;
    let mut sat = (0.52 - 0.045 * ring).max(0.18);
    let mut val = 0.96;
    if !is_dir {
        sat *= 0.80;
        val = 0.89;
    }
    hsv(hue, sat, val)
}

/// Plain sRGB HSV decoded into Rune's linear sRGB [`Color`].
pub fn hsv(h: f32, s: f32, v: f32) -> Color {
    let h6 = h.rem_euclid(1.0) * 6.0;
    let c = v * s;
    let x = c * (1.0 - (h6 % 2.0 - 1.0).abs());
    let (r, g, b) = match h6 as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = v - c;
    Color {
        r: srgb_decode((r + m).clamp(0.0, 1.0)),
        g: srgb_decode((g + m).clamp(0.0, 1.0)),
        b: srgb_decode((b + m).clamp(0.0, 1.0)),
        a: 1.0,
    }
}

/// Interpolate in gamma-encoded sRGB so hover highlights match perceptual expectations.
pub fn lerp_srgb(a: Color, b: Color, t: f32) -> Color {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: f32, y: f32| {
        let sx = srgb_encode(x);
        let sy = srgb_encode(y);
        srgb_decode(sx + (sy - sx) * t)
    };
    Color {
        r: mix(a.r, b.r),
        g: mix(a.g, b.g),
        b: mix(a.b, b.b),
        a: a.a + (b.a - a.a) * t,
    }
}

pub fn hovered(c: Color) -> Color {
    lerp_srgb(c, Color::WHITE, 0.32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_is_red_small_is_violet() {
        assert_eq!(rainbow_position(0.9), 0.0);
        assert_eq!(rainbow_position(SHARE_RED), 0.0);
        assert_eq!(rainbow_position(SHARE_VIOLET), 1.0);
        assert_eq!(rainbow_position(0.0), 1.0);
        assert!(rainbow_position(0.1) < rainbow_position(0.01));
        let step = rainbow_position(0.02) - rainbow_position(0.2);
        assert!((rainbow_position(0.002) - rainbow_position(0.02) - step).abs() < 1e-5);
    }

    #[test]
    fn hsv_primaries_roundtrip() {
        let red = hsv(0.0, 1.0, 1.0);
        assert!((srgb_encode(red.r) - 1.0).abs() < 1e-5);
        assert!(srgb_encode(red.g).abs() < 1e-5);
        assert!(srgb_encode(red.b).abs() < 1e-5);
    }
}
