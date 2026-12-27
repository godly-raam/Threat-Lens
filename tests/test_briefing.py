from modules.briefing import apply_release_policy, generate_briefing


def media_result(**overrides):
    base = {
        "threat_vector": "Vector B (Auxiliary Media Inspection)",
        "risk_level": "LOW",
        "extension_spoofed": False,
        "media_metrics": {
            "shannon_entropy": 2.5,
            "lsb_extracted_sample": "No readable LSB text in sampled pixels.",
        },
        "inspection_coverage": {"complete": True},
    }
    base.update(overrides)
    return base


def test_low_risk_complete_media_is_eligible_for_release():
    result = apply_release_policy(media_result())
    assert result["automatic_release_eligible"] is True
    assert result["triage_status"] == "NO_CONFIGURED_INDICATORS"
    assert result["ai_analysis"]["threat_severity"] == "LOW"


def test_spoofing_raises_low_risk_and_blocks_release():
    result = apply_release_policy(media_result(extension_spoofed=True))
    assert result["risk_level"] == "MEDIUM"
    assert result["automatic_release_eligible"] is False
    assert result["triage_status"] == "REVIEW_REQUIRED"
    assert result["ai_analysis"]["executive_summary"].startswith("ALERT:")


def test_readable_lsb_and_partial_coverage_block_release():
    readable = apply_release_policy(
        media_result(
            media_metrics={
                "shannon_entropy": 2.5,
                "lsb_extracted_sample": "hidden text",
            }
        )
    )
    partial = apply_release_policy(media_result(inspection_coverage={"complete": False}))
    assert readable["automatic_release_eligible"] is False
    assert partial["automatic_release_eligible"] is False


def test_pdf_briefing_keeps_review_status():
    briefing = generate_briefing(
        {
            "threat_vector": "Vector C (PDF Structural Inspection)",
            "risk_level": "CRITICAL",
            "extension_spoofed": False,
            "document_metrics": {"indicators": ["javascript", "open action"]},
        }
    )
    assert briefing["threat_severity"] == "CRITICAL"
    assert "not proof" in briefing["executive_summary"]
    assert briefing["recommended_action"].startswith("RECOMMENDED: Hold")
