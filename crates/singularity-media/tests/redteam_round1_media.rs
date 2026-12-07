use singularity_media::{
    segment_text_for_read_aloud, DirectStreamRecorder, DynamicRangeCompressor,
    StreamContainerFormat,
};

#[test]
fn rt14_02_drm_after_cap_stop_must_not_leak_buffered_media() {
    let mut rec = DirectStreamRecorder::with_capacity_limit(1024);
    rec.set_tab_context(Some(42), false);
    rec.start_recording(StreamContainerFormat::MatroskaMkvLossless);

    let secret = b"DRM_SENSITIVE_MEDIA_FRAME_PAYLOAD";
    assert!(rec.ingest_stream_segment(secret));

    // Trigger RAM capacity cap, which sets `is_recording = false` while leaving buffered packets intact.
    assert!(!rec.ingest_stream_segment(&vec![0xAAu8; 2048]));

    // Tab subsequently transitions to DRM-protected before finalization.
    rec.set_tab_context(Some(42), true);

    let muxed = rec.stop_and_finalize();
    assert!(
        muxed.is_empty() && !muxed.windows(secret.len()).any(|w| w == secret),
        "RT14-02: DRM activation after a cap-triggered stop must purge buffered media instead of leaking {} bytes",
        muxed.len()
    );
}

#[test]
fn rt14_04_empty_packets_must_not_bypass_ram_capacity_cap() {
    let cap_bytes = 1024usize;
    let mut rec = DirectStreamRecorder::with_capacity_limit(cap_bytes);
    rec.start_recording(StreamContainerFormat::MatroskaMkvLossless);

    let mut accepted = 0usize;
    for _ in 0..4096 {
        if rec.ingest_stream_segment(&[]) {
            accepted += 1;
        } else {
            break;
        }
    }

    assert!(
        accepted < cap_bytes,
        "RT14-04: empty packets bypassed the {cap_bytes}-byte RAM capacity cap (accepted {accepted} empty packets unboundedly)"
    );
}

#[test]
fn rt14_09_compressor_f32_max_must_not_wind_up_envelope() {
    let sr = 48_000.0;
    let mut comp = DynamicRangeCompressor::night_mode(sr);

    // Feed a single 32-frame stereo block containing an extreme finite transient (`f32::MAX`).
    let mut spike = vec![0.0f32; 64];
    spike[0] = f32::MAX;
    spike[1] = -f32::MAX;
    comp.process_interleaved_stereo_pcm(&mut spike);

    let gr_after_spike = comp.last_gain_reduction_db();
    assert!(
        gr_after_spike.is_finite() && gr_after_spike >= -60.0,
        "RT14-09: compressor envelope wound up to {gr_after_spike} dB on f32::MAX transient"
    );

    // Immediately process a normal -6 dBFS stereo block; it must not be silenced by runaway windup.
    let mut normal = vec![0.5f32; 64];
    comp.process_interleaved_stereo_pcm(&mut normal);
    let peak_after = normal
        .iter()
        .copied()
        .map(f32::abs)
        .fold(0.0f32, f32::max);
    assert!(
        peak_after > 0.02,
        "RT14-09: subsequent normal audio was muted to peak={peak_after} after f32::MAX envelope windup (gr={gr_after_spike} dB)"
    );
}

#[test]
fn rt14_10_tts_combining_diacritics_must_not_split_words() {
    // NFD decomposed accents: "cafe\u{0301} re\u{0301}sume\u{0301}"
    let input = "cafe\u{0301} re\u{0301}sume\u{0301}";
    let segments = segment_text_for_read_aloud(input);
    assert_eq!(segments.len(), 1, "expected a single sentence segment");

    let seg = &segments[0];
    let words: Vec<String> = (0..seg.word_ranges.len())
        .filter_map(|idx| seg.word_text(idx))
        .collect();
    assert_eq!(
        words,
        vec!["cafe\u{0301}".to_string(), "re\u{0301}sume\u{0301}".to_string()],
        "RT14-10: combining diacritics must stay attached to their base word instead of splitting words: got {words:?}"
    );
}
