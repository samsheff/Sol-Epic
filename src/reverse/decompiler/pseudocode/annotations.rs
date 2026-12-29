//! Keep domain inferences separate from the executable-looking statements.
//! A wrapped CPI belongs to the caller that prepared its request.

use super::super::{cpi::CpiAction, semantic::AccountReference};
use super::{render, AnnotationKind, Code, Context, Expr, Invocation, Sem, SemanticStatement};

impl Context<'_> {
    pub(super) fn notes(&self, code: &mut Code, s: &SemanticStatement) {
        use AnnotationKind::*;
        for a in &s.annotations {
            let text = match &a.operation {
                ParseProgramInput => "parse_program_input".into(),
                InstructionDispatch {
                    discriminator,
                    target_name,
                    ..
                } => format!(
                    "wire 0x{} -> {}",
                    hex::encode(discriminator),
                    target_name.escape_default()
                ),
                InstructionDecode {
                    discriminator,
                    dispatch_branch_pc,
                    ..
                } => format!(
                    "decode 0x{} for dispatch at pc {dispatch_branch_pc}",
                    hex::encode(discriminator)
                ),
                FrameworkDispatch {
                    discriminator,
                    name,
                    ..
                } => format!(
                    "framework 0x{} -> {}",
                    hex::encode(discriminator),
                    name.escape_default()
                ),
                AnchorError { code, name, source } => {
                    let location = source
                        .as_ref()
                        .map(|s| format!(" at {:?}:{}", s.file, s.line))
                        .unwrap_or_default();
                    format!("AnchorError::{name}({code}){location}")
                }
                RequireAccount {
                    account,
                    constraint,
                    error,
                    ..
                } => {
                    let who = self.account(*account);
                    let error = error.map(|n| format!(", error {n}")).unwrap_or_default();
                    format!(
                        "require {}({who}){error}",
                        render::constraint_name(*constraint)
                    )
                }
                CpiRequest { request } => {
                    self.cpi(code, s.pc, a.confidence, request);
                    continue;
                }
            };
            code.line(format!(
                "// Inferred ({:.2}, pc {}) {text}",
                a.confidence, s.pc
            ));
        }
        if let Some(ix) = self.invocations.get(&s.pc) {
            self.cpi(code, s.pc, ix.confidence, ix);
        }
    }

    pub(super) fn account(&self, account: AccountReference) -> String {
        match account {
            AccountReference::Input { index } => format!("accounts[{index}]"),
            AccountReference::FunctionArgument { register, .. } => {
                self.names.value(&Expr::register(register.0))
            }
        }
    }

    fn annotation_value(&self, value: &Sem) -> String {
        match value {
            Sem::Register { register } => self.names.value(&Expr::register(register.0)),
            Sem::Load { pc, .. } => self.names.load(*pc),
            Sem::Cast {
                signed,
                width,
                value,
            } => {
                let ty = if *signed { "i" } else { "u" };
                format!("({ty}{width}){}", self.annotation_value(value))
            }
            _ => render::render_expression(value),
        }
    }

    fn cpi(&self, code: &mut Code, pc: usize, confidence: f32, request: &Invocation) {
        let flag = |v| match v {
            Some(true) => "yes",
            Some(false) => "no",
            None => "?",
        };
        let description = request
            .action
            .as_ref()
            .map(|a| {
                render::action_call(a, |x| {
                    x.as_ref()
                        .map(|value| self.annotation_value(value))
                        .unwrap_or_else(|| "?".into())
                })
            })
            .unwrap_or_else(|| "unknown action".into());
        if request.action.is_some() {
            code.line(format!(
                "// Inferred ({confidence:.2}, pc {pc}) CPI {description}"
            ));
        } else {
            code.line(format!("// CPI at pc {pc} | {description}"));
        }
        code.line(format!(
            "//   program {} | invoke pc {} | signer seeds {}",
            request.program_id.as_deref().unwrap_or("?"),
            request.pc,
            flag(request.signed)
        ));
        for account in request.action.iter().flat_map(CpiAction::accounts) {
            let key = if let Some(key) = &account.pubkey {
                format!("key {key}")
            } else {
                match &account.pubkey_pointer {
                    // The read may be fused into a store in this view.
                    Some(Sem::Load { pc, .. }) => format!("key pointer read at pc {pc}"),
                    Some(value) => format!("key pointer {}", self.annotation_value(value)),
                    None => "key ?".into(),
                }
            };
            let role = format!("{:?}", account.role).to_lowercase();
            code.line(format!(
                "//   {role} | {key} | signer={} writable={}",
                flag(account.is_signer),
                flag(account.is_writable)
            ));
        }
    }
}
