mod render

import rng

pub struct FrameOut {
    fb: vec[i64],
    hash: i64,
}

pub fn make_framebuffer(width: i64, height: i64) -> vec[i64] {
    let total = width * height
    let mut fb: vec[i64] = []
    let mut i = 0
    while i < total {
        fb.push(0)
        i = i + 1
    }
    return fb
}

pub fn render_frame(
    fb_in: vec[i64],
    px: vec[i64],
    py: vec[i64],
    energy: vec[i64],
    n: i64,
    width: i64,
    height: i64,
    step_idx: i64
) -> FrameOut {
    let mut fb = fb_in
    let mut y = 0
    while y < height {
        let row_off = y * width
        let mut x = 0
        while x < width {
            fb[row_off + x] = (x * 3 + y * 5 + step_idx) & 255
            x = x + 1
        }
        y = y + 1
    }

    let mut i = 0
    while i < n {
        let cx = px[i] / 4096
        let cy = py[i] / 4096
        let color = ((energy[i] / 64) + i * 7) & 255
        let mut dy = -2
        while dy <= 2 {
            let py_pix = cy + dy
            if py_pix >= 0 && py_pix < height {
                let row = py_pix * width
                let mut dx = -2
                while dx <= 2 {
                    if dx * dx + dy * dy <= 5 {
                        let px_pix = cx + dx
                        if px_pix >= 0 && px_pix < width {
                            let idx = row + px_pix
                            fb[idx] = (fb[idx] + color) & 65535
                        }
                    }
                    dx = dx + 1
                }
            }
            dy = dy + 1
        }
        i = i + 1
    }

    let total = width * height
    let mut h = 1469598103 & 2147483647
    let mut k = 0
    while k < total {
        h = mix_hash(h, fb[k])
        k = k + 1
    }

    return FrameOut { fb: fb, hash: h }
}
