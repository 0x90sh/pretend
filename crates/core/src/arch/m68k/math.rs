//! Transcendental functions of the 68881, computed with about 120 bits and rounded once. The series
//! use `i128` fixed point with 125 fraction bits for values between -4 and 4.

use crate::soft::{Class, Env, Num};

const POINT: i32 = 125;
const ONE: i128 = 1 << POINT;

const fn num(e: i32, m: u128) -> Num {
    Num { neg: false, c: Class::Num, e, m, sig: false }
}

pub(super) const PI: Num = num(1, 0xc90f_daa2_2168_c234_c4c6_628b_80dc_1cd1);
pub(super) const LN2: Num = num(-1, 0xb172_17f7_d1cf_79ab_c9e3_b398_03f2_f6af);
pub(super) const LN10: Num = num(1, 0x935d_8ddd_aaa8_ac16_ea56_d62b_82d3_0a29);
pub(super) const LOG2_E: Num = num(0, 0xb8aa_3b29_5c17_f0bb_be87_fed0_691d_3e89);
const LOG2_10: Num = num(1, 0xd49a_784b_cd1b_8afe_492b_f6ff_4daf_db4d);
pub(super) const LOG10_2: Num = num(-2, 0x9a20_9a84_fbcf_f798_8f89_59ac_0b7c_9178);
pub(super) const LOG10_E: Num = num(-2, 0xde5b_d8a9_3728_7195_355b_aaaf_ad33_dc32);
pub(super) const E: Num = num(1, 0xadf8_5458_a2bb_4a9a_afdc_5620_273d_3cf2);
/// 2 / pi, starting with the bit for one half, long enough for the largest exponent.
const TWO_BY_PI: [u64; 262] = [
    0xa2f9_836e_4e44_1529,
    0xfc27_57d1_f534_ddc0,
    0xdb62_9599_3c43_9041,
    0xfe51_63ab_debb_c561,
    0xb724_6e3a_424d_d2e0,
    0x0649_2eea_09d1_921c,
    0xfe1d_eb1c_b129_a73e,
    0xe882_35f5_2ebb_4484,
    0xe99c_7026_b45f_7e41,
    0x3991_d639_8353_39f4,
    0x9c84_5f8b_bdf9_283b,
    0x1ff8_97ff_de05_980f,
    0xef2f_118b_5a0a_6d1f,
    0x6d36_7ecf_27cb_09b7,
    0x4f46_3f66_9e5f_ea2d,
    0x7527_bac7_ebe5_f17b,
    0x3d07_39f7_8a52_92ea,
    0x6bfb_5fb1_1f8d_5d08,
    0x5603_3046_fc7b_6bab,
    0xf0cf_bc20_9af4_361d,
    0xa9e3_9161_5ee6_1b08,
    0x6599_855f_14a0_6840,
    0x8dff_d880_4d73_2731,
    0x0606_1556_ca73_a8c9,
    0x60e2_7bc0_8c6b_47c4,
    0x19c3_67cd_dce8_092a,
    0x8359_c476_8b96_1ca6,
    0xddaf_44d1_5719_053e,
    0xa5ff_0705_3f7e_33e8,
    0x32c2_de4f_9832_7dbb,
    0xc33d_26ef_6b1e_5ef8,
    0x9f3a_1f35_caf2_7f1d,
    0x87f1_2190_7c7c_246a,
    0xfa6e_d577_2d30_433b,
    0x15c6_14b5_9d19_c3c2,
    0xc4ad_414d_2c5d_000c,
    0x467d_862d_71e3_9ac6,
    0x9b00_6233_7cd2_b497,
    0xa7b4_d555_37f6_3ed7,
    0x1810_a3fc_764d_2a9d,
    0x64ab_d770_f87c_6357,
    0xb07a_e715_1756_49c0,
    0xd9d6_3b38_84a7_cb23,
    0x2477_8ad6_2354_5ab9,
    0x1f00_1b0a_f1df_ce19,
    0xff31_9f6a_1e66_6157,
    0x9947_fbac_d87f_7eb7,
    0x6522_89e8_3260_bfe6,
    0xcdc4_ef09_366c_d43f,
    0x5dd7_de16_de3b_5892,
    0x9bde_2822_d2e8_8628,
    0x4d58_e232_cac6_16e3,
    0x08cb_7de0_50c0_17a7,
    0x1df3_5be0_1834_132e,
    0x6212_8301_4883_5b8e,
    0xf57f_b0ad_f2e9_1e43,
    0x4a48_d367_10d8_ddaa,
    0x425f_aece_616a_a428,
    0x0ab4_99d3_f2a6_067f,
    0x775c_83c2_a388_3c61,
    0x7873_8a5a_8caf_bdd7,
    0x6f63_a62d_cbbf_f4ef,
    0x818d_67c1_2645_ca55,
    0x36d9_cad2_a828_8d61,
    0xc277_c912_1426_049b,
    0x4612_c459_c444_c5c8,
    0x91b2_4df3_1700_ad43,
    0xd4e5_4929_10d5_fdfc,
    0xbe00_cc94_1eee_ce70,
    0xf53e_1380_f1ec_c3e7,
    0xb328_f8c7_9405_933e,
    0x71c1_b309_2ef3_450b,
    0x9c12_887b_20ab_9fb5,
    0x2ec2_9247_2f32_7b6d,
    0x550c_90a7_721f_e76b,
    0x96cb_314a_1679_e279,
    0x4189_dff4_9794_e884,
    0xe6e2_9731_996b_ed88,
    0x365f_5f0e_fdbb_b49a,
    0x486c_a467_4272_7132,
    0x5d8d_b815_9f09_e5bc,
    0x2531_8d39_74f7_1c05,
    0x3001_0c0d_6808_4b58,
    0xee2c_90aa_4702_e774,
    0x24d6_bda6_7df7_7248,
    0x6eef_169f_a694_8ef6,
    0x91b4_5153_d1f2_0acf,
    0x3398_207e_4bf5_6863,
    0xb25f_3edd_035d_407f,
    0x8985_2952_55c0_6437,
    0x10d8_6d32_4832_754c,
    0x5bd4_714e_6e54_45c1,
    0x090b_69f5_2ad5_6614,
    0x9d07_2750_045d_db3b,
    0xb4c5_76ea_17f9_877d,
    0x6b49_ba27_1d29_6996,
    0xaccc_c654_14ad_6ae2,
    0x9089_d988_5072_2cbe,
    0xa404_9407_7770_30f3,
    0x27fc_00a8_71ea_49c2,
    0x663d_e064_83dd_9797,
    0x3fa3_fd94_438c_860d,
    0xde41_319d_3992_8c70,
    0xdde7_b717_3bdf_082b,
    0x3715_a080_5c93_805a,
    0x9211_10d8_e80f_af80,
    0x6c4b_ffdb_0f90_3876,
    0x1859_15a5_62bb_cb61,
    0xb989_c7bd_4010_04f2,
    0xd227_7549_f6b6_ebbb,
    0x22db_aa14_0a2f_2689,
    0x7683_6433_3b09_1a94,
    0x0eaa_3a51_c2a3_1dae,
    0xedaf_1226_5c4d_c26d,
    0x9c7a_2d97_56c0_833f,
    0x03f6_f009_8c40_2b99,
    0x316d_07b4_3915_200c,
    0x5bc3_d8c4_92f5_4bad,
    0xc6a5_ca4e_cd37_a736,
    0xa9e6_9492_ab68_42dd,
    0xde63_19ef_8c76_528b,
    0x6837_dbfc_aba1_ae31,
    0x15df_a1ae_00da_fb0c,
    0x664d_64b7_05ed_3065,
    0x29bf_5657_3aff_47b9,
    0xf96a_f3be_75df_9328,
    0x3080_abf6_8c66_15cb,
    0x0406_22fa_1de4_d9a4,
    0xb33d_8f1b_5709_cd36,
    0xe942_4ea4_be13_b523,
    0x331a_aaf0_a865_4fa5,
    0xc1d2_0f3f_0bcd_785b,
    0x76f9_2304_8b7b_7217,
    0x8953_a6c6_e26e_6f00,
    0xebef_584a_9bb7_dac4,
    0xba66_aacf_cf76_1d02,
    0xd12d_f1b1_c199_8c77,
    0xadc3_da48_86a0_5df7,
    0xf480_c62f_f0ac_9aec,
    0xddbc_5c3f_6dde_d01f,
    0xc790_b6db_2a3a_25a3,
    0x9aaf_0093_53ad_0457,
    0xb6b4_2d29_7e80_4ba7,
    0x07da_0eaa_76a1_597b,
    0x2a12_162d_b7dc_fde5,
    0xfafe_db89_fdbe_896c,
    0x76e4_fca9_0670_803e,
    0x156e_85ff_87fd_073e,
    0x2833_6761_8618_2aea,
    0xbd4d_afe7_b36e_6d8f,
    0x3967_955b_bf31_48d7,
    0x8416_df30_432d_c735,
    0x6125_ce70_c9b8_cb30,
    0xfd6c_bfa2_00a4_e46c,
    0x05a0_dd5a_476f_21d2,
    0x1262_845c_b949_6170,
    0xe056_6b01_5299_3755,
    0x50b7_d51e_c4f1_335f,
    0x6e13_e430_5da9_2e85,
    0xc3b2_1d36_32a1_a4b7,
    0x08d4_b1ea_21f7_16e4,
    0x698f_77ff_2780_030c,
    0x2d40_8da0_cd4f_99a5,
    0x20d3_a2b3_0a5d_2f42,
    0xf9b4_cbda_11d0_be7d,
    0xc1db_9bbd_17ab_81a2,
    0xca5c_6a08_1755_2e55,
    0x0027_f014_7f86_07e1,
    0x640b_148d_4196_debe,
    0x872a_fdda_b625_6b34,
    0x897b_fef3_059e_bfb9,
    0x4f6a_68a8_2a4a_5ac4,
    0x4fbc_f82d_985a_d795,
    0xc7f4_8d4d_0da6_3a20,
    0x5f57_a4b1_3f14_9538,
    0x8001_20cc_86dd_71b6,
    0xdec9_f560_bf11_654d,
    0x6b07_01ac_b08c_d0c0,
    0xb248_5551_0efb_1ec3,
    0x7295_3b06_a335_40c0,
    0x7bdc_06cc_45e0_fa29,
    0x4ec8_cad6_41f3_e8de,
    0x647c_d864_9b31_bed9,
    0xc397_a4d4_5877_c5e3,
    0x6913_daf0_3c3a_ba46,
    0x1846_5f75_55f5_bdd2,
    0xc692_6e5d_2eac_ed44,
    0x0e42_3e1c_87c4_61e9,
    0xfd29_f3d6_e7ca_7c22,
    0x3591_6fc5_e008_8dd7,
    0xffe2_6a6e_c6fd_b0c1,
    0x0893_745d_7cb2_ad6b,
    0x9d6e_cd7b_723e_6a11,
    0xc6a9_cff7_df73_29ba,
    0xc9b5_5100_b70d_b2e2,
    0x24ba_7460_7de5_8ad8,
    0x742c_150d_0c18_8194,
    0x667e_1629_0176_7a9f,
    0xbefd_fdef_4556_367e,
    0xd913_d9ec_b9ba_8bfc,
    0x97c4_27a8_31c3_6ef1,
    0x36c5_9456_a8d8_b5a8,
    0xb40e_cccf_2d89_1234,
    0x576f_8956_2ce3_ce99,
    0xb920_d6aa_5e6b_9c2a,
    0x3ecc_5f11_4a0b_fdfb,
    0xf4e1_6d3b_8e2c_86e2,
    0x84d4_e9a9_b4fc_d1ee,
    0xefc9_352e_6139_2f44,
    0x2138_c8d9_1b0a_fc81,
    0x6a4a_fbd8_1c2f_84b4,
    0x538c_994e_cc22_54dc,
    0x552a_d6c6_c096_190b,
    0xb870_1a64_9569_605a,
    0x26ee_523f_0f11_7f11,
    0xb5f4_f5cb_fc2d_bc34,
    0xeebc_34cc_5de8_605e,
    0xdd9b_8e67_ef33_92b8,
    0x17c9_9b58_61bc_57e1,
    0xc683_5110_3ed8_4871,
    0xdddd_1c2d_a118_af46,
    0x2c21_d7f3_5998_7ad9,
    0xc054_9efa_864f_fc06,
    0x56ae_79e5_3622_8922,
    0xad38_dc93_67aa_e855,
    0x3826_829b_e7ca_a40d,
    0x51b1_3399_0ed7_a948,
    0x0569_f0b2_65a7_887f,
    0x974c_8836_d1f9_b392,
    0x214a_827b_21cf_98dc,
    0x9f40_5547_dc3a_74e1,
    0x42eb_67df_9dfe_5fd4,
    0x5ea4_677b_7aac_baa2,
    0xf655_2388_2b55_ba41,
    0x086e_5986_2a21_8347,
    0x39e6_e389_d49e_e540,
    0xfb49_e956_ffca_0f1c,
    0x8a59_c52b_fa94_c5c1,
    0xd3cf_c50f_ae5a_db86,
    0xc547_6243_853b_8621,
    0x9479_2c87_6110_7b4c,
    0x2a1a_2c80_12bf_4390,
    0x2688_893c_78e4_c4a8,
    0x7bdb_e5c2_3ac4_eaf4,
    0x268a_67f7_bf92_0d2b,
    0xa365_b193_3d0b_7cbd,
    0xdc51_a463_dd27_dde1,
    0x6919_949a_9529_a828,
    0xce68_b4ed_0920_9f44,
    0xca98_4e63_8270_237c,
    0x7e32_b90f_8ef5_a7e7,
    0x5614_08f1_212a_9db5,
    0x4d7e_6f51_19a5_abf9,
    0xb5d6_df82_61dd_9602,
    0x3616_9f3a_c4a1_a283,
    0x6ded_727a_8d39_a9b8,
    0x825c_326b_5b27_46ed,
    0x3400_7700_d255_f4fc,
    0x4d59_0180_71e0_e13f,
    0x89b2_95f3_64a8_f1ae,
    0xa74b_38fc_4cea_b2bb,
    0x4727_0bab_c3a7_34ba,
];

pub(super) fn whole(v: i64) -> Num {
    Env::number(v as i128, 0)
}

fn mul(a: Num, b: Num) -> Num {
    Env::product(&a, &b).unwrap_or(a)
}

fn div(a: Num, b: Num) -> Num {
    Env::default().ratio(&a, &b, true).unwrap_or(a)
}

fn add(a: Num, b: Num) -> Num {
    Env::default().sum(a, b).unwrap_or(a)
}

fn neg(a: Num) -> Num {
    Num { neg: !a.neg, ..a }
}

fn sub(a: Num, b: Num) -> Num {
    add(a, neg(b))
}

fn times2(a: Num, n: i32) -> Num {
    Num { e: a.e + n, ..a }
}

fn root(a: Num) -> Num {
    Env::root(&a, true).unwrap_or(a)
}

fn about(a: Num) -> Num {
    Num { m: a.m | 1, ..a }
}

/// A number slightly above or below x, closer than any format can represent. Directed rounding only
/// needs to know the side.
fn beside(x: Num, more: bool) -> Num {
    match (more, x.m << 1) {
        (true, _) => about(x),
        (_, 0) => Num { e: x.e - 1, m: u128::MAX, ..x },
        _ => Num { m: x.m - 1, ..x },
    }
}

const NEAR: i32 = -61;

fn fixed(n: Num) -> i128 {
    if n.c != Class::Num {
        return 0;
    }
    let by = 127 - POINT - n.e;
    let v = if by > 127 { 0 } else { (n.m >> by) as i128 };
    if n.neg {
        -v
    } else {
        v
    }
}

fn float(v: i128) -> Num {
    Env::number(v, POINT)
}

fn fmul(a: i128, b: i128) -> i128 {
    const L: u128 = u64::MAX as u128;
    let (x, y) = (a.unsigned_abs(), b.unsigned_abs());
    let (xh, xl, yh, yl) = (x >> 64, x & L, y >> 64, y & L);
    let mid = (xl * yl >> 64) + (xh * yl & L) + (xl * yh & L);
    let high = xh * yh + (xh * yl >> 64) + (xl * yh >> 64) + (mid >> 64);
    let v = (high << 3 | (mid & L) >> 61) as i128;
    if (a < 0) != (b < 0) {
        -v
    } else {
        v
    }
}

fn series(x: i128, by: impl Fn(i128) -> i128) -> i128 {
    let (mut s, mut t, mut k) = (ONE, ONE, 1);
    while t != 0 {
        t = fmul(t, x) / by(k);
        s += t;
        k += 1
    }
    s
}

fn odd(x: i128) -> i128 {
    let (mut s, mut t, mut k) = (ONE, ONE, 3);
    while t != 0 {
        t = fmul(t, x);
        s += t / k;
        k += 2
    }
    s
}

fn small_exp(t: Num) -> Num {
    mul(t, float(series(fixed(t), |k| k + 1)))
}

fn power(y: Num, one: bool) -> Num {
    if y.c != Class::Num {
        return whole(!one as i64);
    }
    if y.e > 20 {
        let far = Num { neg: false, c: Class::Num, e: if y.neg { -100_000 } else { 100_000 }, m: 1 << 127, sig: false };
        return if one { sub(far, whole(1)) } else { about(far) };
    }
    let n = Env::default().whole(&y, 64, true, 0).unwrap_or(0) as i64;
    let r = sub(y, whole(n));
    if r.c == Class::Zero {
        let p = times2(whole(1), n as i32);
        return if one { sub(p, whole(1)) } else { p };
    }
    let p = small_exp(mul(r, LN2));
    if n == 0 && one {
        return about(p);
    }
    let v = times2(add(p, whole(1)), n as i32);
    about(if one { sub(v, whole(1)) } else { v })
}

fn exp(x: Num) -> Num {
    power(mul(x, LOG2_E), false)
}

fn exp_less(x: Num) -> Num {
    if let Some(v) = nearly(x, true) {
        return v;
    }
    if x.e < -1 {
        about(small_exp(x))
    } else {
        power(mul(x, LOG2_E), true)
    }
}

pub(super) fn ten(k: u32) -> Num {
    Env::number(5i128.pow(k), -(k as i32))
}

fn power_of_ten(x: Num) -> Num {
    match Env::default().whole(&x, 16, true, 0) {
        Ok(k @ 0..=27) if sub(x, whole(k as i64)).c == Class::Zero => ten(k as u32),
        _ => power(mul(x, LOG2_10), false),
    }
}

fn from_middle(s: Num) -> Num {
    times2(mul(s, float(odd(fixed(mul(s, s))))), 1)
}

fn nearly(x: Num, more: bool) -> Option<Num> {
    if x.e < -120 {
        Some(beside(x, more != x.neg))
    } else {
        None
    }
}

fn log_parts(x: Num) -> (i64, Num) {
    let up = x.m > 0xb504_f333_f9de_6484_597d_89b3_754a_be9f;
    let m = Num { e: -(up as i32), ..x };
    ((x.e + up as i32) as i64, from_middle(div(sub(m, whole(1)), add(m, whole(1)))))
}

fn ln(x: Num) -> Num {
    let (e, r) = log_parts(x);
    if e == 0 && r.c == Class::Zero {
        r
    } else {
        about(add(mul(whole(e), LN2), r))
    }
}

fn log2(x: Num) -> Num {
    let (e, r) = log_parts(x);
    if r.c == Class::Zero {
        whole(e)
    } else {
        about(add(whole(e), mul(r, LOG2_E)))
    }
}

fn log10(x: Num) -> Num {
    for k in 0..28 {
        if Env::order(&x, &ten(k)).is_eq() {
            return whole(k as i64);
        }
    }
    about(mul(ln(x), LOG10_E))
}

fn ln_more(x: Num) -> Num {
    if let Some(v) = nearly(x, false) {
        return v;
    }
    if x.e < -1 {
        about(from_middle(div(x, add(x, whole(2)))))
    } else {
        ln(add(x, whole(1)))
    }
}

fn atan(x: Num) -> Num {
    if x.c != Class::Num {
        return if x.c == Class::Inf { about(Num { neg: x.neg, ..times2(PI, -1) }) } else { x };
    }
    if x.e > 0 || x.e == 0 && x.m != 1 << 127 {
        let r = atan(Num { neg: false, ..div(whole(1), x) });
        return about(Num { neg: x.neg, ..sub(times2(PI, -1), r) });
    }
    let (mut y, mut n) = (x, 0);
    while y.e >= -4 {
        y = div(y, add(whole(1), root(add(whole(1), mul(y, y)))));
        n += 1
    }
    about(times2(mul(y, float(odd(-fixed(mul(y, y))))), n))
}

fn asin(x: Num) -> Num {
    let x1 = Num { neg: false, ..x };
    let below = root(mul(sub(whole(1), x1), add(whole(1), x1)));
    if below.c == Class::Zero {
        about(Num { neg: x.neg, ..times2(PI, -1) })
    } else {
        atan(div(x, below))
    }
}

fn acos(x: Num) -> Num {
    let (a, b) = (sub(whole(1), x), add(whole(1), x));
    match (a.c, b.c) {
        (Class::Zero, _) => whole(0),
        (_, Class::Zero) => about(PI),
        _ => times2(atan(root(div(a, b))), 1),
    }
}

fn turn(x: Num) -> (u32, Num) {
    if x.e < -1 {
        return (0, x);
    }
    // x = M * 2^s with a 64-bit M. Bits of 2/pi before number s - 2 only contribute multiples of 4,
    // and 384 bits from there on are enough: two bits of the product are the quadrant, the rest is
    // the fraction
    let from = (x.e - 63 - 2 + 128) as usize;
    let word = |i: usize| if (2..264).contains(&i) { TWO_BY_PI[i - 2] } else { 0 };
    let (mut p, mut carry) = ([0u64; 6], 0u128);
    for i in (0..6).rev() {
        let (w, b) = (from / 64 + i, from % 64);
        let v = if b == 0 { word(w) } else { word(w) << b | word(w + 1) >> (64 - b) };
        carry += v as u128 * (x.m >> 64);
        p[i] = carry as u64;
        carry >>= 64
    }
    let mut q = (p[0] >> 62) as u32;
    let mut f: [u64; 6] = std::array::from_fn(|i| p[i] << 2 | p.get(i + 1).unwrap_or(&0) >> 62);
    let less = f[0] >> 63 == 1;
    if less {
        q += 1;
        let mut c = true;
        for v in f.iter_mut().rev() {
            (*v, c) = (!*v).overflowing_add(c as u64)
        }
    }
    let Some(i) = f.iter().position(|&v| v != 0) else { return (q & 3, whole(0)) };
    let z = f[i].leading_zeros();
    let at = |i: usize| *f.get(i).unwrap_or(&0) as u128;
    let top = at(i) << 64 | at(i + 1);
    let m = if z == 0 { top } else { top << z | at(i + 2) >> (64 - z) };
    let r = mul(Num { e: -1 - (64 * i as i32 + z as i32), ..num(0, m) }, times2(PI, -1));
    let r = Num { neg: less, ..r };
    if x.neg {
        (q.wrapping_neg() & 3, neg(r))
    } else {
        (q & 3, r)
    }
}

fn sin_cos(x: Num) -> (Num, Num) {
    let (q, r) = turn(x);
    if r.e < NEAR && r.c == Class::Num {
        return by_quarter(q, beside(r, false), beside(whole(1), false));
    }
    let r2 = -fixed(mul(r, r));
    let s = if r.c == Class::Num { mul(r, float(series(r2, |k| 2 * k * (2 * k + 1)))) } else { r };
    let c = float(series(r2, |k| 2 * k * (2 * k - 1)));
    by_quarter(q, about(s), about(c))
}

fn by_quarter(q: u32, s: Num, c: Num) -> (Num, Num) {
    match q {
        0 => (s, c),
        1 => (c, neg(s)),
        2 => (neg(s), neg(c)),
        _ => (neg(c), s),
    }
}

pub(super) enum Bad {
    Operand,
    Pole(bool),
}

pub(super) fn eval(op: u32, x: Num) -> Result<Num, Bad> {
    let (inf, zero) = (x.c == Class::Inf, x.c == Class::Zero);
    let x1 = Num { neg: false, ..x };
    let one = |n: Num| Env::order(&x1, &n);
    let sign = |n: Num| Num { neg: x.neg, ..n };
    let odd_one = matches!(op, 0x02 | 0x06 | 0x08 | 0x09 | 0x0a | 0x0c | 0x0d | 0x0e | 0x0f);
    if zero && odd_one {
        return Ok(x);
    }
    if x.e < NEAR && x.c == Class::Num {
        match op {
            0x02 | 0x0c | 0x0d | 0x0f => return Ok(beside(x, true)),
            0x09 | 0x0a | 0x0e => return Ok(beside(x, false)),
            0x19 | 0x1d => return Ok(beside(whole(1), op == 0x19)),
            _ => {}
        }
    }
    Ok(match op {
        0x02 if inf => x,
        0x02 => about(times2(sub(exp_less(x), exp_less(neg(x))), -1)),
        0x19 if inf => x1,
        0x19 if zero => whole(1),
        0x19 => about(times2(add(exp(x), exp(neg(x))), -1)),
        0x09 if inf => sign(whole(1)),
        0x09 if x.e > 6 => beside(sign(whole(1)), false),
        0x09 => {
            let v = exp_less(times2(x, 1));
            about(div(v, add(v, whole(2))))
        }
        0x06 if x.neg => match one(whole(1)) {
            std::cmp::Ordering::Less => ln_more(x),
            std::cmp::Ordering::Equal => return Err(Bad::Pole(true)),
            _ => return Err(Bad::Operand),
        },
        0x06 if inf => x,
        0x06 => ln_more(x),
        0x08 if inf => {
            if x.neg {
                sign(whole(1))
            } else {
                x
            }
        }
        0x08 => exp_less(x),
        0x10..=0x12 if inf => {
            if x.neg {
                whole(0)
            } else {
                x
            }
        }
        0x10..=0x12 if zero => whole(1),
        0x10 => exp(x),
        0x11 => power(x, false),
        0x12 => power_of_ten(x),
        0x14..=0x16 if zero => return Err(Bad::Pole(true)),
        0x14..=0x16 if x.neg => return Err(Bad::Operand),
        0x14..=0x16 if inf => x,
        0x14 => ln(x),
        0x15 => log10(x),
        0x16 => log2(x),
        0x0a => atan(x),
        0x0c | 0x0d | 0x1c if one(whole(1)).is_gt() => return Err(Bad::Operand),
        0x0c => asin(x),
        0x0d if one(whole(1)).is_eq() => return Err(Bad::Pole(x.neg)),
        0x0d => about(sign(times2(ln_more(div(times2(x1, 1), sub(whole(1), x1))), -1))),
        0x1c if zero => about(times2(PI, -1)),
        0x1c => acos(x),
        _ if inf => return Err(Bad::Operand),
        0x0e => sin_cos(x).0,
        0x0f => {
            let (s, c) = sin_cos(x);
            about(div(s, c))
        }
        _ if zero => whole(1),
        _ => sin_cos(x).1,
    })
}
