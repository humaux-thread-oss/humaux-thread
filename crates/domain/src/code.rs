//! `domain::code` — closed code-graph vocabularies: snapshot kind, snapshot state, repository provider key, symbol kind, edge
//!   kind and evidence level.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [tests]
//! Invariants: [the crate-root closed_set macro generates each enum, ALL and DB labels; each set equals its CHECK list in
//!   private.code_snapshots / code_symbols / code_edges and control.repositories item by item; a DB value outside the set
//!   parses to None, never a default]
//! Spec: Baseline §27; §78.2; ADR-0114 D-B, D-J

closed_set! { as_db_str, from_db_str, array;
    SnapshotKind {
        Commit => "COMMIT",
        Worktree => "WORKTREE",
    }
}

closed_set! { as_db_str, from_db_str, array;
    /// ADR-0114 D-B/D-D: only READY is readable by query ops.
    SnapshotState {
        Building => "BUILDING",
        Ready => "READY",
        Failed => "FAILED",
        Expired => "EXPIRED",
    }
}

closed_set! { as_db_str, from_db_str, array;
    /// ADR-0114 D-J: the namespace of `control.repositories.external_id`.
    RepositoryProvider {
        Client => "CLIENT",
        /// ADR-0114 D-J: The legacy namespace uses `project_id` as the external ID.
        LegacyProject => "LEGACY_PROJECT",
    }
}

closed_set! { as_db_str, from_db_str, array;
    /// ADR-0114 D-B: Match the `@definition.<kind>` captures in the supported Tree-sitter grammars.
    SymbolKind {
        Class => "CLASS",
        Constant => "CONSTANT",
        Function => "FUNCTION",
        Interface => "INTERFACE",
        Macro => "MACRO",
        Method => "METHOD",
        /// ADR-0114 D-B: Every parsed file has a module symbol as the source of its top-level edges.
        Module => "MODULE",
        Type => "TYPE",
    }
}

closed_set! { as_db_str, from_db_str, array;
    EdgeKind {
        Defines => "DEFINES",
        References => "REFERENCES",
        Calls => "CALLS",
        Imports => "IMPORTS",
        Implements => "IMPLEMENTS",
        Inherits => "INHERITS",
    }
}

closed_set! { as_db_str, from_db_str, array;
    EvidenceLevel {
        /// ADR-0114 D-E: A syntax name match is a candidate, since it does not establish the target's identity.
        SyntaxCandidate => "syntax_candidate",
        SemanticResolved => "semantic_resolved",
        RuntimeObserved => "runtime_observed",
    }
}
