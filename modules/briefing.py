NO_LSB_TEXT = "No readable LSB text in sampled pixels."


def generate_briefing(triage_data: dict) -> dict:
    vector = triage_data.get("threat_vector", "")
    risk = triage_data.get("risk_level", "LOW")
    spoofed = triage_data.get("extension_spoofed", False)
    points = []
    action = "Hold for analyst review."

    if "Executable" in vector:
        family = triage_data.get("malware_family") or "unknown family"
        confidence = triage_data.get("confidence")
        confidence_text = (
            f"{confidence}% top-family confidence"
            if confidence is not None
            else "no model confidence available"
        )

        if risk in {"HIGH", "CRITICAL"}:
            points.append(
                f"The ResNet-50 family classifier produced a high-confidence family match to '{family}' ({confidence_text})."
            )
            points.append(
                "Grad-CAM highlights image regions that contributed to the model's family score; it is an attribution map, not proof of malicious code."
            )
            action = "RECOMMENDED: Hold the sample, preserve its hash, and verify with an independent endpoint or sandbox tool."
        elif risk == "MEDIUM":
            points.append(
                f"The executable is in the manual-review band with a top-family score of {confidence_text}."
            )
            action = "RECOMMENDED: Do not execute; verify provenance and obtain a second detection signal."
        else:
            points.append(
                f"The model did not produce a reliable closed-set family match ({confidence_text})."
            )
            points.append(
                "This result is UNKNOWN, not benign. The closed-set model cannot determine whether an unseen or legitimate executable is safe."
            )
            action = "RECOMMENDED: Hold for analyst review; verify provenance and use independent endpoint protection."
    elif "PDF" in vector:
        metrics = triage_data.get("document_metrics") or {}
        indicators = metrics.get("indicators") or []
        if risk == "CRITICAL":
            points.append("The PDF contains a high-risk combination of selected active-content indicators.")
            points.append("This is a structural signal, not proof that an exploit executed.")
            action = "RECOMMENDED: Hold the document and escalate for full PDF object analysis in an isolated workflow."
        elif risk == "MEDIUM":
            points.append("The PDF contains selected structural indicators: " + ", ".join(indicators) + ".")
            action = "RECOMMENDED: Hold for analyst review and verify the sender before opening."
        else:
            points.append("No selected indicators were found in the visible PDF bytes.")
            points.append("Compressed or obfuscated objects are not decoded, so the document remains unverified.")
            action = "RECOMMENDED: Keep the document on hold until a full-object PDF parser or independent analysis is used."
    else:
        metrics = triage_data.get("media_metrics") or {}
        entropy = metrics.get("shannon_entropy", 0.0)
        lsb = metrics.get("lsb_extracted_sample", "")
        if risk == "HIGH":
            points.append(
                f"The image's grayscale pixel entropy is unusually high ({entropy} bits/pixel). "
                "This can occur in compressed, noisy, encrypted, or steganographic content."
            )
            action = "RECOMMENDED: Hold the image for manual inspection and corroborate with a steganalysis tool."
        elif risk == "MEDIUM":
            points.append(
                f"The image's grayscale pixel entropy is elevated ({entropy} bits/pixel); this is a heuristic signal, not a malware verdict."
            )
            action = "RECOMMENDED: Inspect the source and review the LSB sample before release."
        else:
            points.append(
                f"The image's grayscale pixel entropy is {entropy} bits/pixel, below the configured inspection threshold."
            )
            action = "RECOMMENDED: No high-entropy indicator was detected; retain standard attachment precautions."
        if lsb and lsb != NO_LSB_TEXT:
            points.append(f"Sampled red-channel LSB output (not validated as a payload): '{lsb[:60]}'.")

    if spoofed:
        points.insert(0, "ALERT: The file extension does not agree with its detected content type.")

    return {
        "executive_summary": " ".join(points),
        "recommended_action": action,
        "threat_severity": risk,
    }


def apply_release_policy(result: dict) -> dict:
    if result.get("extension_spoofed") and result.get("risk_level") in {"LOW", "UNKNOWN"}:
        result["risk_level"] = "MEDIUM"
        result["verdict"] = "SUSPICIOUS / EXTENSION SPOOFING"

    coverage = result.get("inspection_coverage") or {"complete": False}
    vector = str(result.get("threat_vector") or "")
    media_metrics = result.get("media_metrics") or {}
    lsb_sample = str(media_metrics.get("lsb_extracted_sample") or "")
    readable_lsb = bool(lsb_sample and lsb_sample != NO_LSB_TEXT)
    eligible = (
        vector.startswith("Vector B")
        and result.get("risk_level") == "LOW"
        and coverage.get("complete") is True
        and not result.get("extension_spoofed")
        and not readable_lsb
    )
    result["automatic_release_eligible"] = bool(eligible)
    result["triage_status"] = "NO_CONFIGURED_INDICATORS" if eligible else "REVIEW_REQUIRED"
    result["inspection_coverage"] = coverage
    result["ai_analysis"] = generate_briefing(result)
    return result
