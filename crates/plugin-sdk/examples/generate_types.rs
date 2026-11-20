#[cfg(feature = "typescript")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use plugin_sdk::public_dto::*;
    use std::{env, fs, path::PathBuf};
    use ts_rs::{Config, TS};

    let mut args = env::args().skip(1);
    let mode = args.next().ok_or("expected --write or --check")?;
    let path = PathBuf::from(args.next().ok_or("expected output path")?);
    if args.next().is_some() || !matches!(mode.as_str(), "--write" | "--check") {
        return Err("usage: generate_types (--write|--check) <output>".into());
    }

    let cfg = Config::default();
    let mut output = String::from(
        "// GENERATED from plugin-sdk/src/public_dto.rs; do not edit.\n\
         export type Id = string;\nexport type U64 = string;\n",
    );
    macro_rules! emit {
        ($($ty:ty),+ $(,)?) => {
            $(
                output.push_str("export ");
                output.push_str(&<$ty as TS>::decl(&cfg));
                output.push('\n');
            )+
        };
    }
    emit!(
        Protocol,
        Health,
        Strategy,
        OperationState,
        Platform,
        Libc,
        SupportStatus,
        RuntimePhase,
        ConnectionMode,
        SyncState,
        OperationKind,
        Command,
        ErrorCode,
        Stamp,
        Request<()>,
        ApiResult<()>,
        ApiError,
        Accepted,
        OperationDto,
        NodeViewDto,
        GroupDto,
        SubscriptionDto,
        RuntimeDto,
        CapabilitySummary,
        DomainDto,
        IpDto,
        ActionDto,
        Network,
        Sniff,
        PortRangeDto,
        RuleDto,
        GroupDraftDto,
        HealthSettingsDto,
        ProbeRequest,
        ReplaceRules,
        RuntimeAction,
        RuntimeRequest,
        SecretInput,
        ImportRequest,
        SecretReplaceRequest,
        ConflictDto,
        Resolution,
        ResolveConflict,
        ConfirmationRequest,
        AppSnapshotDto,
        UpdateComponent,
        UpdateOfferDto,
        NodeHealthDto,
        EventPayload,
        AppEvent,
        EventSubscriptionDto,
        Empty,
        Items<()>,
        NodesListRequest,
        NodesListResponse,
        ImportFileRequest,
        OperationRequest,
        NodesRemoveRequest,
        IdRequest,
        SubscriptionSettingsRequest,
        GroupRemoveRequest,
        RulesResponse,
        UpdatesCheckRequest,
        UpdatesCheckResponse,
        UpdateApplyRequest,
        CoreRollbackRequest,
        ConfirmationResponse,
        EventsCloseRequest,
        EventsCloseResponse,
    );
    output.push_str(&typescript_command_contracts());
    if mode == "--check" {
        if fs::read(&path)? != output.as_bytes() {
            return Err("generated TypeScript differs from the checked-in file".into());
        }
    } else {
        fs::write(&path, output)?;
    }
    Ok(())
}

#[cfg(not(feature = "typescript"))]
fn main() {
    eprintln!("enable the typescript feature to generate public types");
    std::process::exit(1);
}
