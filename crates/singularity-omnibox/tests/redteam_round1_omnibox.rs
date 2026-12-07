use singularity_omnibox::omnibox::{eval_math_expr, evaluate_instant_answer, InstantAnswerKind};

#[test]
fn redteam_15_02_unary_minus_precedence_in_exponentiation() {
    let val = eval_math_expr("-2^2").expect("eval -2^2");
    assert!(
        (val - (-4.0)).abs() < 1e-12,
        "REDTEAM-15-02: standard math precedence requires -2^2 == -(2^2) == -4.0, got {val}"
    );

    // Parenthesized negative base must still yield +4.0.
    let paren = eval_math_expr("(-2)^2").expect("eval (-2)^2");
    assert!((paren - 4.0).abs() < 1e-12);

    let ans = evaluate_instant_answer("-2^2").expect("instant answer for -2^2");
    assert_eq!(
        ans.copy_value, "-4",
        "REDTEAM-15-02: evaluate_instant_answer(\"-2^2\") must return -4, got {:?}",
        ans.copy_value
    );
}

#[test]
fn redteam_15_03_temperature_below_absolute_zero_must_be_rejected() {
    for impossible in [
        "-300 C to K",
        "-273.16 C to F",
        "-1 K to C",
        "-10 K to F",
        "-500 F to C",
        "-460 F to K",
    ] {
        let ans = evaluate_instant_answer(impossible);
        assert!(
            ans.is_none(),
            "REDTEAM-15-03: temperature below absolute zero ({impossible:?}) must be rejected, got {ans:?}"
        );
    }

    // Exact absolute zero (0 K == -273.15 °C) remains physically valid.
    let abs_zero = evaluate_instant_answer("0 K to C").expect("0 K to C is valid");
    assert_eq!(abs_zero.kind, InstantAnswerKind::UnitConversion);
    assert_eq!(abs_zero.copy_value, "-273.15");
}

#[test]
fn redteam_15_07_bitwise_negative_result_uses_signed_hex_and_bin() {
    let ans = evaluate_instant_answer("-1 & -1").expect("evaluate -1 & -1");
    assert_eq!(ans.kind, InstantAnswerKind::DevBitwise);
    assert_eq!(ans.copy_value, "-1");

    let hex_detail = ans
        .details
        .iter()
        .find(|(k, _)| k == "HEX")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let bin_detail = ans
        .details
        .iter()
        .find(|(k, _)| k == "BIN")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");

    assert_eq!(
        hex_detail, "-0x1",
        "REDTEAM-15-07: negative bitwise result must format HEX as signed '-0x1' (not 128-bit two's complement), got {hex_detail:?}"
    );
    assert_eq!(
        bin_detail, "-0b1",
        "REDTEAM-15-07: negative bitwise result must format BIN as signed '-0b1' (not 128-bit two's complement), got {bin_detail:?}"
    );
    assert!(
        ans.result.contains("-0x1"),
        "REDTEAM-15-07: headline result must display signed '-0x1', got {:?}",
        ans.result
    );
}
