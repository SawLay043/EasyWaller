use eframe::egui::IconData;

const ICON_SIZE: usize = 64;
const SUPERSAMPLE: usize = 4;

/// Generates a crisp 64x64 RGBA firewall shield & brick-wall icon matching
/// Easy Waller's dark slate and crimson palette.
pub fn load_app_icon() -> IconData {
    let mut rgba = Vec::with_capacity(ICON_SIZE * ICON_SIZE * 4);

    for py in 0..ICON_SIZE {
        for px in 0..ICON_SIZE {
            let mut r_acc = 0.0_f32;
            let mut g_acc = 0.0_f32;
            let mut b_acc = 0.0_f32;
            let mut a_acc = 0.0_f32;

            for sy in 0..SUPERSAMPLE {
                for sx in 0..SUPERSAMPLE {
                    let fx = (px as f32 + (sx as f32 + 0.5) / SUPERSAMPLE as f32)
                        / ICON_SIZE as f32;
                    let fy = (py as f32 + (sy as f32 + 0.5) / SUPERSAMPLE as f32)
                        / ICON_SIZE as f32;

                    // Normalized coordinates in [-1.0, 1.0], y downwards.
                    let x = fx * 2.0 - 1.0;
                    let y = fy * 2.0 - 1.0;

                    let [r, g, b, a] = sample_icon(x, y);
                    // Premultiplied alpha accumulation for clean anti-aliased edges.
                    r_acc += r * a;
                    g_acc += g * a;
                    b_acc += b * a;
                    a_acc += a;
                }
            }

            let inv_samples = 1.0 / (SUPERSAMPLE * SUPERSAMPLE) as f32;
            let alpha = a_acc * inv_samples;
            if alpha > 1e-4 {
                let r = (r_acc * inv_samples / alpha).clamp(0.0, 1.0);
                let g = (g_acc * inv_samples / alpha).clamp(0.0, 1.0);
                let b = (b_acc * inv_samples / alpha).clamp(0.0, 1.0);
                rgba.push((r * 255.0).round() as u8);
                rgba.push((g * 255.0).round() as u8);
                rgba.push((b * 255.0).round() as u8);
                rgba.push((alpha * 255.0).round() as u8);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }

    IconData {
        rgba,
        width: ICON_SIZE as u32,
        height: ICON_SIZE as u32,
    }
}

/// Signed distance to the shield silhouette (negative = inside, positive = outside).
fn shield_sdf(x: f32, y: f32) -> f32 {
    let ax = x.abs();

    // Gently arched top edge: highest at center (-0.88), curving down toward shoulders (-0.79).
    let top_y = -0.88 + 0.14 * ax * ax;
    let d_top = top_y - y;

    // Side & lower taper profile.
    let bottom_y = 0.88_f32;
    let shoulder_y = -0.10_f32;

    let half_w = if y <= shoulder_y {
        // Subtle inward taper from top shoulder (0.78) to mid-shield (0.74).
        let t = ((y - (-0.88)) / (shoulder_y - (-0.88))).clamp(0.0, 1.0);
        0.78 - 0.04 * t
    } else if y < bottom_y {
        // Smooth convex taper to the bottom point.
        let t = ((y - shoulder_y) / (bottom_y - shoulder_y)).clamp(0.0, 1.0);
        0.74 * (1.0 - t.powf(1.65))
    } else {
        0.0
    };

    let d_side = ax - half_w;
    let d_bottom = y - bottom_y;

    // Smooth-max corner rounding so the shoulders and tip look crisp yet polished.
    let k = 0.06_f32;
    let d_top_side = smooth_max(d_top, d_side, k);
    smooth_max(d_top_side, d_bottom, 0.05)
}

fn smooth_max(a: f32, b: f32, k: f32) -> f32 {
    let h = (k - (a - b).abs()).max(0.0) / k;
    a.max(b) + h * h * k * 0.25
}

fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t.clamp(0.0, 1.0)
}

fn lerp_rgb(c0: [f32; 3], c1: [f32; 3], t: f32) -> [f32; 3] {
    [
        lerp(c0[0], c1[0], t),
        lerp(c0[1], c1[1], t),
        lerp(c0[2], c1[2], t),
    ]
}

fn rgb(r: u8, g: u8, b: u8) -> [f32; 3] {
    [r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0]
}

/// Evaluates whether (x, y) lies inside one of the staggered firewall bricks
/// and returns the brick's local vertical coordinate [0.0, 1.0] for bevel shading.
fn brick_hit(x: f32, y: f32) -> Option<f32> {
    // 3 bold running-bond brick courses that remain legible down to 16x16.
    const ROWS: [(f32, f32, bool); 3] = [
        (-0.56, -0.25, false), // Top row: 2 bricks (center mortar)
        (-0.14, 0.17, true),   // Middle row: 3 bricks (staggered)
        (0.28, 0.59, false),   // Bottom row: 2 bricks (center mortar)
    ];

    const MORTAR_HALF: f32 = 0.055;

    for (y0, y1, staggered) in ROWS {
        if y >= y0 && y <= y1 {
            let in_mortar = if staggered {
                (x - (-0.31)).abs() < MORTAR_HALF || (x - 0.31).abs() < MORTAR_HALF
            } else {
                x.abs() < MORTAR_HALF
            };
            if !in_mortar {
                let local_v = (y - y0) / (y1 - y0);
                return Some(local_v);
            }
        }
    }
    None
}

fn sample_icon(x: f32, y: f32) -> [f32; 4] {
    let d = shield_sdf(x, y);
    if d > 0.0 {
        return [0.0, 0.0, 0.0, 0.0];
    }

    let grad_y = ((y + 0.88) / 1.76).clamp(0.0, 1.0);

    // Outer metallic slate border for high contrast on both light and dark taskbars.
    let rim_width = 0.105_f32;
    let inner_pad = 0.165_f32;

    let mut color = if d > -rim_width {
        let top_rim = rgb(148, 163, 184); // Slate 400
        let bot_rim = rgb(51, 65, 85); // Slate 700
        let mut c = lerp_rgb(top_rim, bot_rim, grad_y);

        // Subtle dark outer edge definition (1px hairline) for light-mode titlebars.
        if d > -0.025 {
            c = lerp_rgb(c, rgb(15, 23, 42), 0.55);
        }
        c
    } else {
        // Deep slate shield interior matching app's panel/window fill.
        let bg_top = rgb(24, 33, 47);
        let bg_bot = rgb(12, 16, 22);
        let mut c = lerp_rgb(bg_top, bg_bot, grad_y);

        // Crimson firewall brick wall inset inside the shield.
        if d < -inner_pad {
            if let Some(local_v) = brick_hit(x, y) {
                let crimson_top = rgb(239, 68, 68); // Red 500
                let crimson_bot = rgb(185, 28, 28); // Red 700
                let mut brick = lerp_rgb(crimson_top, crimson_bot, grad_y);

                // Subtle top highlight & bottom shade on each brick course.
                if local_v < 0.16 {
                    brick = lerp_rgb(brick, rgb(254, 202, 202), 0.25);
                } else if local_v > 0.84 {
                    brick = lerp_rgb(brick, rgb(127, 29, 29), 0.35);
                }
                c = brick;
            }
        }
        c
    };

    // Subtle diagonal glass sheen across the upper-left quadrant of the shield.
    if x + y < -0.18 && d <= -rim_width {
        color = lerp_rgb(color, [1.0, 1.0, 1.0], 0.06);
    }

    [color[0], color[1], color[2], 1.0]
}
