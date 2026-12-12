//! The one-rule local profile accepts only a single short lowercase ASCII map.
use super::*;
use barnacle::objects::ReceiptObservation;

pub(super) const TEXT: &str = "CL_TYPE_TEXT_ASCII";

pub(super) fn scope() -> ApprovedScope {
    let config = Config::default();
    let effective = EffectiveProfile {
        objects: Options {
            scan_normalized_script: false,
            ..Options::default()
        },
        dconf_imports: true,
        load_certificates: true,
        certificates_loaded: false,
        phishing_loaded: false,
        file_magic_loaded: false,
        section_hashes_loaded: false,
        import_hashes_loaded: false,
        allowlist_active: false,
        scan_limit: 100 << 20,
        early_raw: false,
        needs_hashes: true,
        has_hash_rules: true,
    };
    let observations = [
        (ReceiptStage::Classification, StageOutcome::Returned),
        (ReceiptStage::BeforeRawDispatch, StageOutcome::Unrecognized),
        (ReceiptStage::RawSignatureEvaluation, StageOutcome::Returned),
        (ReceiptStage::RawTypeDispatch, StageOutcome::Unrecognized),
        (ReceiptStage::AfterRawDispatch, StageOutcome::Unrecognized),
    ]
    .map(|(stage, outcome)| ReceiptObservation {
        scope: StageScope::Object(TEXT),
        stage,
        outcome,
        count: 1,
    });
    ApprovedScope {
        identity: ApprovedIdentity::LocalReceipt {
            requested: Box::new(RequestedProfile::capture(&config, PuaPolicy::Disabled)),
            effective,
        },
        scratch_ordering: ScratchOrderingEvidence::SingleTextMap,
        root_type: TEXT,
        encountered_types: vec![TEXT],
        patterns: vec![ApprovedPattern {
            receipt: ReceiptPattern {
                kind: ReceiptKind::Classified,
                root: true,
                initial_type: TEXT,
                raw_type_eligible: true,
                encountered_types: vec![TEXT],
                observations: observations.into(),
                terminal: ReceiptTerminal::Returned,
            },
            stages: ReceiptStage::OBJECT_STAGES
                .iter()
                .map(|&stage| StagePolicy {
                    file_type: TEXT,
                    stage,
                    disposition: disposition(stage),
                })
                .collect(),
        }],
    }
}

// Exhaustive so a new receipt stage always requires an applicability decision.
fn disposition(stage: ReceiptStage) -> StageDisposition {
    use ReceiptStage::*;
    match stage {
        Classification => StageDisposition::Observed {
            returned: 1,
            unrecognized: 0,
            rationale: "The built-in classifier must classify the whole root as ASCII text.",
        },
        RawSignatureEvaluation => StageDisposition::Observed {
            returned: 1,
            unrecognized: 0,
            rationale: "The exact-size hash rule needs one whole-file lookup.",
        },
        BeforeRawDispatch | RawTypeDispatch | AfterRawDispatch => StageDisposition::Observed {
            returned: 0,
            unrecognized: 1,
            rationale: "Lowercase letters alone have no container, embedded header, or text markup.",
        },
        RawTypePrepare | RawTypeFinish => StageDisposition::Excluded {
            rationale: "The only database is an HDB with no external file magic.",
        },
        ScriptNormalization => StageDisposition::Excluded {
            rationale: "No body or logical rule requests a normalized script view.",
        },
        EmbeddedHandler
        | PdfPrecedence
        | PdfInventory
        | PdfCrossReference
        | PdfPhysicalOrder
        | PdfEncryptedDirectory
        | PdfPackedDirectory
        | PdfPackedContents
        | PdfPackedMembers
        | PdfImage
        | PdfPhysicalObject
        | PdfSecurity
        | PdfStream
        | PdfText
        | PdfHookPre
        | PdfHookParsed
        | PdfHookPostDump
        | PdfHookEnd
        | ChmMemberMinimumSize
        | HtmlProjectionMinimumSize
        | InstallShieldMemberMinimumSize
        | GzipRecursionDenial
        | TarSiblingFinding
        | ZipMembers
        | ZipDirectory
        | ZipCentralMetadata
        | ZipLocalMetadata
        | ZipCandidate
        | ZipEmbedded
        | ZipLocalHeader
        | ZipMember
        | OlePrecedence
        | OleInventory
        | OleStream
        | OleMso
        | OlePackageShortCopy
        | OleNativePayload
        | OleOfficeKind
        | OleVbaEligibility
        | OleVbaProject
        | OleWordBasic
        | OleVbaDirectory
        | OleTemporaryPass
        | OleWorkbookSurvey
        | OleTemporaryWorkbook
        | OleWorkbookReport
        | OleWorkbookImage
        | OleWorkbookPass
        | OlePowerPoint => StageDisposition::Excluded {
            rationale: "A single ASCII map has no document, archive, or extracted object.",
        },
        Finalization => StageDisposition::Excluded {
            rationale: "Finalization belongs to the scan and must run exactly once outside the map.",
        },
    }
}
