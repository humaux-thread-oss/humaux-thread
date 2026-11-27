#![feature(rustc_private)]

extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_span;

use rustc_driver::{Callbacks, Compilation};
use rustc_hir::def::{DefKind, Res};
use rustc_hir::intravisit::{self, Visitor};
use rustc_hir::{Expr, ExprKind, Node};
use rustc_middle::ty::{Instance, InstanceKind, TyCtxt, TypingEnv};
use rustc_span::Span;
use rustc_span::def_id::{DefId, LocalDefId};
use std::io::{BufWriter, Write};
use std::path::PathBuf;

struct Probe {
    source: PathBuf,
    crate_name: String,
    features: Vec<String>,
    target: String,
    out_dir: String,
    output: BufWriter<std::fs::File>,
}

struct Calls<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    owner: LocalDefId,
    typeck_root: LocalDefId,
    output: &'a mut BufWriter<std::fs::File>,
}

impl Calls<'_, '_> {
    fn position(&self, span: Span) -> String {
        if span.is_dummy() {
            return "-".into();
        }
        let loc = self.tcx.sess.source_map().lookup_char_pos(span.lo());
        format!(
            "{}:{}:{}",
            loc.file.name.prefer_local_unconditionally(),
            loc.line,
            loc.col.0 + 1
        )
    }

    fn definition(&self, id: Option<DefId>) -> [String; 4] {
        id.map_or_else(
            || std::array::from_fn(|_| "-".into()),
            |id| {
                [
                    format!("{id:?}"),
                    self.tcx.def_path_str(id),
                    self.tcx.crate_name(id.krate).to_string(),
                    self.position(self.tcx.def_span(id)),
                ]
            },
        )
    }
}

impl<'tcx> Visitor<'tcx> for Calls<'_, 'tcx> {
    fn visit_expr(&mut self, expr: &'tcx Expr<'tcx>) {
        let tcx = self.tcx;
        let typeck = tcx.typeck(self.typeck_root);
        let (def, span, kind) = match expr.kind {
            ExprKind::Path(ref path) => (
                match typeck.qpath_res(path, expr.hir_id) {
                    Res::Def(DefKind::Fn | DefKind::AssocFn, def) => Some(def),
                    _ => None,
                },
                expr.span,
                match tcx.hir_node(tcx.parent_hir_id(expr.hir_id)) {
                    Node::Expr(parent)
                        if matches!(
                            parent.kind, ExprKind::Call(callee, _) if callee.hir_id == expr.hir_id
                        ) =>
                    {
                        "call"
                    }
                    _ => "value",
                },
            ),
            ExprKind::MethodCall(segment, ..) => (
                typeck.type_dependent_def_id(expr.hir_id),
                segment.ident.span,
                "method",
            ),
            _ => (None, expr.span, "other"),
        };
        if let Some(def) = def {
            let args = typeck.node_args(expr.hir_id);
            let (selected, unresolved) = if tcx.trait_of_assoc(def).is_none() {
                (Some(def), "")
            } else if args.is_empty() || args.len() != tcx.generics_of(def).count() {
                (None, "trait-arguments-unavailable")
            } else {
                let selected = Instance::try_resolve(
                    tcx,
                    TypingEnv::post_analysis(tcx, self.typeck_root),
                    def,
                    args,
                )
                .ok()
                .flatten()
                .filter(|instance| !matches!(instance.def, InstanceKind::Virtual(..)))
                .map(|instance| instance.def_id());
                (
                    selected,
                    if selected.is_none() {
                        "open-dispatch"
                    } else {
                        ""
                    },
                )
            };
            let callsite = span.source_callsite();
            let spelling = tcx
                .sess
                .source_map()
                .span_to_snippet(span)
                .unwrap_or_default()
                .split_whitespace()
                .collect::<String>();
            writeln!(
                self.output,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                self.position(callsite),
                self.position(callsite.shrink_to_hi()),
                self.position(span),
                tcx.def_path_str(self.owner),
                kind,
                spelling,
                span.from_expansion(),
                unresolved,
                self.definition(Some(def)).join("\t"),
                self.definition(selected).join("\t"),
            )
            .expect("write H2 position");
        }
        intravisit::walk_expr(self, expr);
    }
}

impl Callbacks for Probe {
    fn after_analysis<'tcx>(
        &mut self,
        _: &rustc_interface::interface::Compiler,
        tcx: TyCtxt<'tcx>,
    ) -> Compilation {
        for owner in tcx.hir_body_owners() {
            let typeck_root = tcx.typeck_root_def_id(owner.to_def_id()).expect_local();
            Calls {
                tcx,
                owner,
                typeck_root,
                output: &mut self.output,
            }
            .visit_body(tcx.hir_body_owned_by(owner));
        }
        writeln!(
            self.output,
            "unit\t{}\t{}\t{}\t{}\t{}",
            self.source.display(),
            self.crate_name,
            self.features.join(","),
            self.target,
            self.out_dir
        )
        .expect("write H2 compiler unit");
        self.output.flush().expect("flush H2 compiler unit");
        Compilation::Continue
    }
}

fn main() -> std::process::ExitCode {
    let mut args: Vec<_> = std::env::args().collect();
    args.remove(0);
    let flag = |name: &str| args.windows(2).find(|pair| pair[0] == name).map(|p| &p[1]);
    let source = args.iter().skip(1).find(|arg| arg.ends_with(".rs"));
    let (Some(source), Some(crate_name)) = (source, flag("--crate-name")) else {
        return std::process::Command::new(&args[0])
            .args(&args[1..])
            .status()
            .expect("run Cargo compiler probe")
            .code()
            .map_or(std::process::ExitCode::FAILURE, |code| {
                std::process::ExitCode::from(code as u8)
            });
    };
    let source = std::fs::canonicalize(source).expect("resolve compiler input");
    let mut features: Vec<_> = args
        .windows(2)
        .filter(|pair| pair[0] == "--cfg")
        .filter_map(|pair| pair[1].strip_prefix("feature=\"")?.strip_suffix('"'))
        .map(str::to_owned)
        .collect();
    features.sort_unstable();
    let output = PathBuf::from(std::env::var_os("H2_RAW").expect("H2_RAW"));
    let output = output.join(format!("{}.tsv", std::process::id()));
    let mut probe = Probe {
        source,
        crate_name: crate_name.clone(),
        features,
        target: flag("--target").map_or_else(|| "host".into(), Clone::clone),
        out_dir: flag("--out-dir").map_or_else(String::new, Clone::clone),
        output: BufWriter::new(std::fs::File::create(output).expect("create H2 receipt")),
    };
    rustc_driver::catch_with_exit_code(|| rustc_driver::compiler_entrypoint(&args, &mut probe))
}
