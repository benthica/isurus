use crate::rng::mix_hash;

pub fn make_framebuffer(width: usize, height: usize) -> Vec<i64> {
    vec![0i64; width * height]
}

pub fn render_frame(
    fb: &mut [i64],
    px: &[i64],
    py: &[i64],
    energy: &[i64],
    n: usize,
    width: usize,
    height: usize,
    step_idx: i64,
) -> i64 {
    let w = width as i64;
    let h_i = height as i64;
    for y in 0..height {
        let row_off = y * width;
        let yi = y as i64;
        for x in 0..width {
            fb[row_off + x] = ((x as i64) * 3 + yi * 5 + step_idx) & 255;
        }
    }

    for i in 0..n {
        let cx = px[i] / 4096;
        let cy = py[i] / 4096;
        let color = ((energy[i] / 64) + (i as i64) * 7) & 255;
        let mut dy = -2i64;
        while dy <= 2 {
            let py_pix = cy + dy;
            if py_pix >= 0 && py_pix < h_i {
                let row = (py_pix as usize) * width;
                let mut dx = -2i64;
                while dx <= 2 {
                    if dx * dx + dy * dy <= 5 {
                        let px_pix = cx + dx;
                        if px_pix >= 0 && px_pix < w {
                            let idx = row + (px_pix as usize);
                            fb[idx] = (fb[idx] + color) & 65535;
                        }
                    }
                    dx += 1;
                }
            }
            dy += 1;
        }
    }

    let mut h: i64 = 1_469_598_103 & 2_147_483_647;
    for &pix in fb.iter() {
        h = mix_hash(h, pix);
    }
    h
}
