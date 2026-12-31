//! Syntax-aware ownership, test inventory and platform API checks.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use quote::ToTokens;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprCall, ExprMethodCall, Item, Meta, Path as SynPath, Token, UseTree};

const PIPELINE_PATH: &str = "crates/http-access-runtime/src/pipeline.rs";
const HEADER_HYGIENE_PATH: &str = "crates/http-access-runtime/src/header_hygiene.rs";
const PRODUCT_HEADER_ADAPTER_PATH: &str = "src/proxy/headers.rs";
const PRODUCT_FACTS_PATH: &str = "src/proxy/facts.rs";
const PRODUCT_FACTS_CALLABLES: &[&str] = &[
    "associated:from_lease",
    "associated:ingress",
    "associated:into_facts",
    "associated:into_parts",
    "associated:protocol",
    "free:body_metadata",
    "free:http_method",
    "free:http_version",
    "free:neutral_headers",
    "free:partition_ingress_headers",
    "free:partition_internal_context",
    "free:product_headers",
    "free:single_content_length",
    "free:upgrade_intent",
    "free:validate_raw_ingress_headers",
    "free:validate_request_fact_shape",
    "free:validate_standalone_connect_ingress_request",
    "free:validate_standalone_ingress_request",
];
const PRODUCT_HEADER_CALLABLES: &[&str] = &[
    "associated:head",
    "associated:head",
    "associated:into_parts",
    "associated:into_parts",
    "free:neutral_headers",
    "free:neutral_method",
    "free:neutral_version",
    "free:product_headers",
    "free:product_protocol",
    "free:sanitize_product_request",
    "free:sanitize_untrusted_connect_ingress_request",
    "free:sanitize_untrusted_ingress_request",
];
const HEADER_OPERATIONS: &[&str] = &[
    "sanitize_request_head",
    "sanitize_connect_request_head",
    "prepare_request_head",
    "prepare_upgrade_request_head",
    "sanitize_response_headers",
    "prepare_upgrade_response_headers",
    "validate_header_projection",
    "prepartition_connection_nominations",
    "is_prepartition_caller_credential_header",
];
const HEADER_TYPES: &[&str] = &[
    "HeaderHygieneError",
    "SanitizedRequestHead",
    "SanitizedConnectRequestHead",
    "PreparedRequestTargetForm",
    "PreparedRequestTarget",
    "PreparedRequestHead",
];
const LEGACY_PRODUCT_HEADER_TYPES: &[&str] = &[
    "RequestTargetForm",
    "HeaderPreparationError",
    "SanitizedRequest",
    "UpgradeIntent",
];
const LEGACY_PRODUCT_HEADER_FUNCTIONS: &[&str] = &[
    "sanitize_untrusted_request",
    "sanitize_untrusted_connect_request",
    "extract_upgrade_intent",
    "single_upgrade_protocol",
    "valid_upgrade_protocol",
    "is_http_token",
    "strict_connection_header_tokens",
    "connection_header_tokens",
    "strip_request_hop_by_hop",
    "strip_response_hop_by_hop",
    "strip_hop_by_hop",
    "te_is_trailers_only",
    "validate_h2_te",
    "canonical_path_and_query",
    "is_hop_by_hop",
    "prepare_origin_request",
    "prepare_origin_upgrade_request",
    "prepare_origin_request_head",
    "prepare_downstream_upgrade_response",
];
const PRODUCT_HEADER_FORBIDDEN_IDENTIFIERS: &[&str] = &["HashSet", "BTreeSet", "CanonicalUrl"];
const HOP_HEADER_IDENTIFIERS: &[&str] = &[
    "CONNECTION",
    "KEEP_ALIVE",
    "PROXY_AUTHENTICATE",
    "PROXY_AUTHORIZATION",
    "TE",
    "TRAILER",
    "TRANSFER_ENCODING",
    "UPGRADE",
];
const HOP_HEADER_NAMES: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
const HEADER_FORBIDDEN_TRANSPORT_ROOTS: &[&str] = &[
    "http",
    "http_body",
    "hyper",
    "h2",
    "tokio",
    "tokio_rustls",
    "rustls",
];
const GUARDED_PRODUCT_PATHS: &[&str] = &[
    "src/proxy/ingress.rs",
    "src/proxy/forwarding_adapter.rs",
    "src/proxy/upgrade_relay.rs",
    "src/http1/ingress.rs",
];
const SAFE_BARE_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "cfg",
    "column",
    "compile_error",
    "concat",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "env",
    "eprintln",
    "file",
    "format",
    "format_args",
    "include_bytes",
    "include_str",
    "json",
    "line",
    "macro_rules",
    "matches",
    "module_path",
    "option_env",
    "panic",
    "pin",
    "println",
    "stringify",
    "thread_local",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];
const SAFE_QUALIFIED_MACROS: &[&str] = &[
    "serde_json::json",
    "tokio::join",
    "tokio::pin",
    "tokio::select",
    "tokio::task_local",
    "tokio::try_join",
    "tracing::debug",
    "tracing::error",
    "tracing::info",
    "tracing::trace",
    "tracing::warn",
];
const SAFE_MACRO_IMPORTS: &[&str] = &["serde_json::json", "std::env", "std::pin::pin"];

#[derive(Clone, Copy, Eq, PartialEq)]
enum CfgValue {
    True,
    False,
    Unknown,
}

#[derive(Default)]
struct ActiveCfg {
    flags: BTreeSet<String>,
    values: BTreeMap<String, BTreeSet<String>>,
}

static ACTIVE_CFG: OnceLock<ActiveCfg> = OnceLock::new();

impl CfgValue {
    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }
}

#[derive(Default)]
struct Results {
    decisions: Vec<String>,
    pipeline_definitions: Vec<String>,
    dispatches: BTreeMap<&'static str, Vec<String>>,
    product_violations: BTreeSet<String>,
    macro_definitions: BTreeSet<(String, String)>,
    macro_invocations: BTreeSet<(String, String)>,
    macro_imports: BTreeSet<(String, String, String)>,
    glob_imports: BTreeSet<String>,
    trusted_namespace_shadows: BTreeSet<String>,
}

#[derive(Default)]
struct HeaderResults {
    operation_definitions: BTreeMap<String, Vec<String>>,
    type_definitions: BTreeMap<String, Vec<String>>,
    operation_calls: BTreeMap<String, Vec<String>>,
    operation_references: BTreeMap<String, Vec<String>>,
    transport_aliases: BTreeSet<String>,
    header_paths: Vec<(String, Vec<String>)>,
    product_callables: BTreeMap<String, Vec<String>>,
    violations: BTreeSet<String>,
}

#[derive(Default)]
struct FactResults {
    constructor_calls: Vec<String>,
    visible_field_definitions: Vec<String>,
    visible_field_calls: Vec<String>,
    into_facts_calls: Vec<String>,
    violations: BTreeSet<String>,
}

struct FactScanner<'a> {
    relative: &'a str,
    function: Option<String>,
    fact_bindings: BTreeSet<String>,
    visible_field_bindings: BTreeSet<String>,
    results: &'a mut FactResults,
}

impl FactScanner<'_> {
    fn call_location(&self) -> String {
        self.function.as_ref().map_or_else(
            || format!("{}::<module>", self.relative),
            |function| format!("{}::{function}", self.relative),
        )
    }

    fn violation(&mut self, message: impl Into<String>) {
        self.results
            .violations
            .insert(format!("{}: {}", self.relative, message.into()));
    }

    fn is_fact_constructor_path(&self, path: &SynPath) -> bool {
        let segments = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        matches!(segments.as_slice(), [.., owner, constructor]
            if constructor == "new" && self.fact_bindings.contains(owner))
    }

    fn is_visible_fields_path(&self, path: &SynPath) -> bool {
        path.segments.last().is_some_and(|segment| {
            self.visible_field_bindings
                .contains(&segment.ident.to_string())
        })
    }

    fn policy_source(&self) -> bool {
        self.relative.starts_with("src/policy/")
            || self.relative == "src/standalone_policy_provider.rs"
    }

    fn inspect_macro_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        for token in tokens {
            match token {
                proc_macro2::TokenTree::Ident(identifier) => {
                    let identifier = identifier.to_string();
                    if self.fact_bindings.contains(&identifier) {
                        self.violation(
                            "fact constructors and aliases are forbidden inside production macros",
                        );
                    }
                    if identifier == "neutral_headers" {
                        self.violation(
                            "the deleted product neutral_headers funnel is forbidden inside production macros",
                        );
                    }
                    if identifier == "into_facts" {
                        self.violation(
                            "the deleted product into_facts materializer is forbidden inside production macros",
                        );
                    }
                    if self.visible_field_bindings.contains(&identifier) {
                        self.violation(
                            "visible_fields and aliases are forbidden inside production macros",
                        );
                    }
                }
                proc_macro2::TokenTree::Group(group) => {
                    self.inspect_macro_tokens(group.stream());
                }
                proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for FactScanner<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if excluded_from_production(item_attributes(item)) {
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_expr(&mut self, expression: &'ast Expr) {
        if excluded_from_production(expression_attributes(expression)) {
            return;
        }
        visit::visit_expr(self, expression);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let identifier = item.sig.ident.to_string();
        if identifier.starts_with("canonicalize_http_") {
            self.violation(format!(
                "product-owned URL canonicalizer definition is forbidden: {identifier}"
            ));
        }
        if self.policy_source() && identifier.starts_with("canonicalize_http_") {
            self.violation("production policy and decision code must not re-normalize URLs");
        }
        if item.sig.ident == "neutral_headers" {
            self.violation("the deleted product neutral_headers funnel may not be restored");
        }
        if item.sig.ident == "visible_fields" {
            self.results
                .visible_field_definitions
                .push(self.relative.to_owned());
            if self.relative != "src/proxy/private_fields.rs" {
                self.violation("visible_fields must remain inside the private-field owner");
            }
        }
        let previous = self.function.replace(item.sig.ident.to_string());
        visit::visit_item_fn(self, item);
        self.function = previous;
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if item.ident == "url" {
            self.violation("the product URL module must not be restored");
        }
        visit::visit_item_mod(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if excluded_from_production(&item.attrs) {
            return;
        }
        let previous = self.function.replace(item.sig.ident.to_string());
        visit::visit_impl_item_fn(self, item);
        self.function = previous;
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if excluded_from_production(&item.attrs) {
            return;
        }
        let previous = self.function.replace(item.sig.ident.to_string());
        visit::visit_trait_item_fn(self, item);
        self.function = previous;
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let mut bindings = Vec::new();
        collect_use_bindings(&item.tree, Vec::new(), &mut bindings);
        for binding in bindings {
            let Some(original) = binding.path.last() else {
                continue;
            };
            let Some(bound) = binding.binding else {
                continue;
            };
            if self.policy_source() && original.starts_with("canonicalize_http_") {
                self.violation("production policy and decision code must not re-normalize URLs");
            }
            if original == "InterceptedRequestFacts" {
                if bound != *original {
                    self.violation(
                        "InterceptedRequestFacts import must not be renamed around the ingress funnel",
                    );
                }
                self.fact_bindings.insert(bound.clone());
            }
            if original == "neutral_headers" {
                self.violation("the deleted product neutral_headers funnel may not be imported");
            }
            if original == "visible_fields" {
                if bound != *original {
                    self.violation(
                        "visible_fields import must not be renamed around the private-field funnel",
                    );
                }
                self.visible_field_bindings.insert(bound);
            }
        }
        visit::visit_item_use(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if matches!(
            item.ident.to_string().as_str(),
            "CanonicalUrl" | "CanonicalAuthority" | "UrlError" | "CompiledUrlPattern"
        ) {
            self.violation(format!(
                "product-owned URL type definition is forbidden: {}",
                item.ident
            ));
        }
        if matches!(item.ty.as_ref(), syn::Type::Path(path) if path.path.segments.last().is_some_and(|segment| self.fact_bindings.contains(&segment.ident.to_string())))
        {
            self.fact_bindings.insert(item.ident.to_string());
            self.violation(
                "InterceptedRequestFacts type aliases are forbidden around the ingress funnel",
            );
        }
        visit::visit_item_type(self, item);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if let Some(path) = called_path(call.func.as_ref()) {
            let location = self.call_location();
            if self.is_fact_constructor_path(path) {
                self.results.constructor_calls.push(location.clone());
                if self.relative != "src/proxy/private_fields.rs"
                    || self.function.as_deref() != Some("rebuild_standalone_facts")
                {
                    self.violation(
                        "InterceptedRequestFacts::new must remain inside rebuild_standalone_facts",
                    );
                }
            }
            if self.is_visible_fields_path(path) {
                self.results.visible_field_calls.push(location);
                if self.relative != "src/proxy/private_fields.rs"
                    || self.function.as_deref() != Some("partition_standalone_private_fields")
                {
                    self.violation(
                        "visible_fields must remain inside partition_standalone_private_fields",
                    );
                }
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
        if self.is_fact_constructor_path(&expression.path)
            && (self.relative != "src/proxy/private_fields.rs"
                || self.function.as_deref() != Some("rebuild_standalone_facts"))
        {
            self.violation(
                "InterceptedRequestFacts::new reference must remain inside rebuild_standalone_facts",
            );
        }
        visit::visit_expr_path(self, expression);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if excluded_from_production(&local.attrs) {
            return;
        }
        if let Some(initializer) = &local.init
            && let Some(path) = called_path(&initializer.expr)
        {
            if self.is_fact_constructor_path(path)
                && (self.relative != "src/proxy/private_fields.rs"
                    || self.function.as_deref() != Some("rebuild_standalone_facts"))
            {
                self.violation(
                        "InterceptedRequestFacts::new alias must remain inside rebuild_standalone_facts",
                    );
            }
            if self.is_visible_fields_path(path)
                && (self.relative != "src/proxy/private_fields.rs"
                    || self.function.as_deref() != Some("partition_standalone_private_fields"))
            {
                self.violation(
                    "visible_fields alias must remain inside partition_standalone_private_fields",
                );
            }
        }
        visit::visit_local(self, local);
    }

    fn visit_path(&mut self, path: &'ast SynPath) {
        let segments = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        if segments
            .windows(2)
            .any(|pair| pair[0] == "crate" && pair[1] == "url")
        {
            self.violation("the product URL module must not be restored");
        }
        if self.policy_source()
            && segments
                .iter()
                .any(|segment| segment.starts_with("canonicalize_http_"))
        {
            self.violation("production policy and decision code must not re-normalize URLs");
        }
        visit::visit_path(self, path);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if matches!(
            item.ident.to_string().as_str(),
            "CanonicalUrl" | "CanonicalAuthority" | "UrlError" | "CompiledUrlPattern"
        ) {
            self.violation(format!(
                "product-owned URL type definition is forbidden: {}",
                item.ident
            ));
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if matches!(
            item.ident.to_string().as_str(),
            "CanonicalUrl" | "CanonicalAuthority" | "UrlError" | "CompiledUrlPattern"
        ) {
            self.violation(format!(
                "product-owned URL type definition is forbidden: {}",
                item.ident
            ));
        }
        visit::visit_item_enum(self, item);
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        if call.method == "into_facts" {
            self.results.into_facts_calls.push(self.call_location());
            self.violation("the deleted product into_facts materializer may not be restored");
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
        if invocation.path.is_ident("include") {
            self.violation("production include! source is not ownership-audited");
        }
        self.inspect_macro_tokens(invocation.tokens.clone());
        visit::visit_macro(self, invocation);
    }
}

struct HeaderScanner<'a> {
    relative: &'a str,
    shared: bool,
    function: Option<String>,
    results: &'a mut HeaderResults,
}

impl HeaderScanner<'_> {
    fn location(&self) -> String {
        self.relative.to_owned()
    }

    fn call_location(&self) -> String {
        self.function.as_ref().map_or_else(
            || format!("{}::<module>", self.relative),
            |function| format!("{}::{function}", self.relative),
        )
    }

    fn violation(&mut self, message: impl Into<String>) {
        self.results
            .violations
            .insert(format!("{}: {}", self.relative, message.into()));
    }

    fn record_product_callable(&mut self, kind: &str, identifier: &str) {
        if !self.shared
            && matches!(
                self.relative,
                PRODUCT_FACTS_PATH | PRODUCT_HEADER_ADAPTER_PATH
            )
        {
            self.results
                .product_callables
                .entry(self.relative.to_owned())
                .or_default()
                .push(format!("{kind}:{identifier}"));
        }
    }

    fn record_type_definition(&mut self, identifier: &str) {
        if HEADER_TYPES.contains(&identifier) {
            let location = self.location();
            self.results
                .type_definitions
                .entry(identifier.to_owned())
                .or_default()
                .push(location);
            if !self.shared {
                self.violation(format!(
                    "product must not define shared header type {identifier}"
                ));
            }
        }
        if !self.shared && LEGACY_PRODUCT_HEADER_TYPES.contains(&identifier) {
            self.violation(format!(
                "obsolete product header type definition is forbidden: {identifier}"
            ));
        }
    }

    fn inspect_path(&mut self, path: &SynPath) {
        let segments = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        self.inspect_segments(&segments);
    }

    fn inspect_segments(&mut self, segments: &[String]) {
        if self.shared && self.relative == HEADER_HYGIENE_PATH {
            self.results
                .header_paths
                .push((self.location(), segments.to_vec()));
        }
        if self.shared
            && self.relative == HEADER_HYGIENE_PATH
            && (segments
                .first()
                .is_some_and(|root| HEADER_FORBIDDEN_TRANSPORT_ROOTS.contains(&root.as_str()))
                || matches!(segments, [root, child, ..] if root == "std" && matches!(child.as_str(), "io" | "net")))
        {
            self.violation(format!(
                "shared header hygiene imports a transport implementation path: {}",
                segments.join("::")
            ));
        }
        if self.shared
            && self.relative == HEADER_HYGIENE_PATH
            && segments
                .first()
                .is_some_and(|root| matches!(root.as_str(), "crate" | "super"))
        {
            self.violation(format!(
                "shared header hygiene must not depend on crate-local modules: {}",
                segments.join("::")
            ));
        }
        if !self.shared {
            for segment in segments {
                if HOP_HEADER_IDENTIFIERS.contains(&segment.as_str())
                    && !product_hop_identifier_allowed(self.relative, segment)
                {
                    self.violation(format!(
                        "product code outside a residual header owner references hop-header semantic {segment}"
                    ));
                }
                if self.relative == PRODUCT_HEADER_ADAPTER_PATH
                    && PRODUCT_HEADER_FORBIDDEN_IDENTIFIERS.contains(&segment.as_str())
                {
                    self.violation(format!(
                        "product header adapter reimplements header semantics through {segment}"
                    ));
                }
            }
        }
    }

    fn inspect_macro_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        let tokens = tokens.into_iter().collect::<Vec<_>>();
        if self.shared
            && self.relative == HEADER_HYGIENE_PATH
            && tokens.windows(4).any(|window| {
                matches!(&window[0], proc_macro2::TokenTree::Ident(identifier) if identifier == "std")
                    && matches!(&window[1], proc_macro2::TokenTree::Punct(punct) if punct.as_char() == ':')
                    && matches!(&window[2], proc_macro2::TokenTree::Punct(punct) if punct.as_char() == ':')
                    && matches!(&window[3], proc_macro2::TokenTree::Ident(identifier) if matches!(identifier.to_string().as_str(), "io" | "net"))
            })
        {
            self.violation(
                "shared header hygiene macro references std::io or std::net transport types",
            );
        }
        for token in &tokens {
            match token {
                proc_macro2::TokenTree::Ident(identifier)
                    if self.shared
                        && self.relative == HEADER_HYGIENE_PATH
                        && HEADER_FORBIDDEN_TRANSPORT_ROOTS
                            .contains(&identifier.to_string().as_str()) =>
                {
                    self.violation(format!(
                        "shared header hygiene macro references transport namespace: {identifier}"
                    ));
                }
                proc_macro2::TokenTree::Ident(identifier)
                    if HEADER_OPERATIONS.contains(&identifier.to_string().as_str()) =>
                {
                    let identifier = identifier.to_string();
                    self.record_operation_reference(&identifier);
                }
                proc_macro2::TokenTree::Ident(identifier)
                    if !self.shared
                        && HOP_HEADER_IDENTIFIERS.contains(&identifier.to_string().as_str()) =>
                {
                    let identifier = identifier.to_string();
                    if !product_hop_identifier_allowed(self.relative, &identifier) {
                        self.violation(format!(
                            "product macro outside a residual header owner references hop-header semantic {identifier}"
                        ));
                    }
                }
                proc_macro2::TokenTree::Group(group) => {
                    self.inspect_macro_tokens(group.stream());
                }
                _ => {}
            }
        }
    }

    fn record_operation_call(&mut self, identifier: &str) {
        let location = self.call_location();
        let allowed = self.shared || operation_allowed_in_product_call(identifier, &location);
        self.results
            .operation_calls
            .entry(identifier.to_owned())
            .or_default()
            .push(location);
        if !allowed {
            self.violation(format!(
                "shared header operation {identifier} called outside its adapter owner"
            ));
        }
    }

    fn record_operation_reference(&mut self, identifier: &str) {
        let location = self.call_location();
        let allowed = self.shared || operation_allowed_in_product_call(identifier, &location);
        self.results
            .operation_references
            .entry(identifier.to_owned())
            .or_default()
            .push(location);
        if !allowed {
            self.violation(format!(
                "shared header operation {identifier} referenced outside its adapter owner"
            ));
        }
    }
}

fn product_hop_identifier_allowed(relative: &str, identifier: &str) -> bool {
    match relative {
        "src/http_body.rs" | "src/proxy/forwarding_adapter.rs" => identifier == "TRAILER",
        "src/proxy/facts.rs" => matches!(identifier, "CONNECTION" | "TRANSFER_ENCODING"),
        "src/proxy/ingress.rs" => matches!(identifier, "CONNECTION" | "TRAILER" | "UPGRADE"),
        "src/http1/ingress.rs" => identifier == "UPGRADE",
        _ => false,
    }
}

fn product_hop_literal_allowed(location: &str) -> bool {
    matches!(
        location,
        "src/config/compiler.rs::base_protected_headers"
            | "src/config/compiler.rs::base_sensitive_value_headers"
            | "src/http1/head.rs::summarize_headers"
            | "src/http1/ingress.rs::validate"
            | "src/http1/ingress.rs::scan"
            | "src/http1/ingress.rs::consume_token_byte"
            | "src/http1/ingress.rs::finish_token"
            | "src/proxy/ingress.rs::observed_ingress_request_kind"
    )
}

fn semantic_header_parser_method(method: &str) -> bool {
    matches!(
        method,
        "split"
            | "split_ascii_whitespace"
            | "split_inclusive"
            | "split_once"
            | "split_terminator"
            | "split_whitespace"
            | "splitn"
            | "rsplit"
            | "rsplit_once"
            | "rsplit_terminator"
            | "rsplitn"
            | "trim"
            | "trim_end"
            | "trim_end_matches"
            | "trim_matches"
            | "trim_start"
            | "trim_start_matches"
    ) || matches!(
        method,
        "eq_ignore_ascii_case"
            | "is_ascii_alphanumeric"
            | "is_ascii_alphabetic"
            | "is_ascii_digit"
            | "is_ascii_hexdigit"
            | "is_ascii_punctuation"
            | "is_ascii_whitespace"
    )
}

fn product_semantic_parser_allowed(location: &str) -> bool {
    matches!(
        location,
        "src/authorization/callback/response.rs::consume"
            | "src/authorization/callback/response.rs::parse"
            | "src/authorization/process_effects.rs::valid_key_byte"
            | "src/authorization/process_effects.rs::validate_base64"
            | "src/authorization/webhook/transport.rs::deliver_one"
            | "src/bin/extract-capture-body.rs::run"
            | "src/capture/mod.rs::sanitize_path_component"
            | "src/certs/mod.rs::persisted_file_key"
            | "src/config/compiler.rs::contains_header"
            | "src/config/compiler.rs::dns_name_has_safe_ascii_shape"
            | "src/config/compiler.rs::is_canonical_control_path_byte"
            | "src/config/compiler.rs::is_http_token_byte"
            | "src/config/compiler.rs::valid_environment_name"
            | "src/config/compiler.rs::validate_base_path"
            | "src/config/compiler.rs::validate_identifier"
            | "src/config/compiler.rs::validate_internal_context"
            | "src/config/compiler.rs::validate_policy"
            | "src/http1/head.rs::comma_tokens"
            | "src/http1/head.rs::summarize_headers"
            | "src/http1/ingress.rs::consume_token_byte"
            | "src/http1/ingress.rs::scan"
            | "src/http1/ingress.rs::validate"
            | "src/http_body.rs::parse_content_encoding"
            | "src/proxy/facts.rs::body_metadata"
            | "src/proxy/facts.rs::single_content_length"
            | "src/proxy/facts.rs::upgrade_intent"
            | "src/proxy/ingress.rs::observed_ingress_request_kind"
            | "src/proxy/upgrade_relay.rs::from_handshake"
            | "src/proxy/upgrade_relay.rs::parse_extensions"
    )
}

impl<'ast> Visit<'ast> for HeaderScanner<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if excluded_from_production(item_attributes(item)) {
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_expr(&mut self, expression: &'ast Expr) {
        if excluded_from_production(expression_attributes(expression)) {
            return;
        }
        visit::visit_expr(self, expression);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if excluded_from_production(&local.attrs) {
            return;
        }
        visit::visit_local(self, local);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.record_product_callable("free", &item.sig.ident.to_string());
        self.record_function_definition(&item.sig.ident.to_string());
        let previous = self.function.replace(item.sig.ident.to_string());
        visit::visit_item_fn(self, item);
        self.function = previous;
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if excluded_from_production(&item.attrs) {
            return;
        }
        self.record_product_callable("associated", &item.sig.ident.to_string());
        self.record_function_definition(&item.sig.ident.to_string());
        let previous = self.function.replace(item.sig.ident.to_string());
        visit::visit_impl_item_fn(self, item);
        self.function = previous;
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if excluded_from_production(&item.attrs) {
            return;
        }
        self.record_product_callable("trait", &item.sig.ident.to_string());
        self.record_function_definition(&item.sig.ident.to_string());
        let previous = self.function.replace(item.sig.ident.to_string());
        visit::visit_trait_item_fn(self, item);
        self.function = previous;
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        self.record_type_definition(&item.ident.to_string());
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        self.record_type_definition(&item.ident.to_string());
        visit::visit_item_enum(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        self.record_type_definition(&item.ident.to_string());
        visit::visit_item_type(self, item);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let mut bindings = Vec::new();
        collect_use_bindings(&item.tree, Vec::new(), &mut bindings);
        for binding in &bindings {
            self.inspect_segments(&binding.path);
            if self.shared
                && self.relative == HEADER_HYGIENE_PATH
                && binding
                    .path
                    .first()
                    .is_some_and(|root| !matches!(root.as_str(), "std" | "http_access_types"))
            {
                self.violation(format!(
                    "shared header hygiene imports a non-neutral dependency: {}",
                    binding.path.join("::")
                ));
            }
            if self.shared
                && binding
                    .path
                    .first()
                    .is_some_and(|root| HEADER_FORBIDDEN_TRANSPORT_ROOTS.contains(&root.as_str()))
            {
                if !matches!(item.vis, syn::Visibility::Inherited) || binding.glob {
                    self.violation(format!(
                        "shared runtime must not re-export or glob-import transport path {}",
                        binding.path.join("::")
                    ));
                }
                if binding.path.len() == 1
                    && let Some(alias) = &binding.binding
                {
                    self.results.transport_aliases.insert(alias.clone());
                }
            }
        }
        if !self.shared {
            for binding in bindings {
                let from_runtime = binding
                    .path
                    .first()
                    .is_some_and(|root| root == "http_access_runtime");
                if from_runtime && binding.glob {
                    self.violation(
                        "glob imports from http_access_runtime are not ownership-audited",
                    );
                    continue;
                }
                let Some(original) = binding.path.last() else {
                    continue;
                };
                if !from_runtime || !HEADER_OPERATIONS.contains(&original.as_str()) {
                    continue;
                }
                if binding.binding.as_ref() != Some(original) {
                    self.violation(format!(
                        "shared header operation import must not be renamed: {original}"
                    ));
                }
                if !operation_allowed_in_product_file(original, self.relative) {
                    self.violation(format!(
                        "shared header operation {original} imported outside its adapter owner"
                    ));
                }
            }
        }
        visit::visit_item_use(self, item);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        let original = item.ident.to_string();
        if self.shared && HEADER_FORBIDDEN_TRANSPORT_ROOTS.contains(&original.as_str()) {
            let alias = item
                .rename
                .as_ref()
                .map_or_else(|| original.clone(), |(_, rename)| rename.to_string());
            self.results.transport_aliases.insert(alias.clone());
            self.violation(format!(
                "shared runtime must not use extern crate transport alias: {original} as {alias}"
            ));
        }
        visit::visit_item_extern_crate(self, item);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if let Some(identifier) = called_header_operation(call.func.as_ref()) {
            self.record_operation_call(&identifier);
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
        if let Some(identifier) = expression.path.segments.last() {
            let identifier = identifier.ident.to_string();
            if HEADER_OPERATIONS.contains(&identifier.as_str()) {
                self.record_operation_reference(&identifier);
            }
        }
        visit::visit_expr_path(self, expression);
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        let method = call.method.to_string();
        if !self.shared
            && semantic_header_parser_method(&method)
            && !product_semantic_parser_allowed(&self.call_location())
        {
            self.violation(format!(
                "{} outside an exact residual parser owner uses semantic parser method .{method}()",
                self.call_location()
            ));
        }
        if !self.shared
            && !product_hop_literal_allowed(&self.call_location())
            && matches!(
                call.method.to_string().as_str(),
                "remove" | "insert" | "append" | "contains_key" | "get" | "get_all" | "entry"
            )
        {
            for argument in &call.args {
                if let Some(name) = literal_header_name(argument)
                    && HOP_HEADER_NAMES.contains(&name.as_str())
                {
                    self.violation(format!(
                            "product code outside a residual header owner uses hop-header literal {name:?} with .{}()",
                            call.method
                        ));
                }
            }
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_lit(&mut self, expression: &'ast syn::ExprLit) {
        if !self.shared
            && !product_hop_literal_allowed(&self.call_location())
            && let Some(name) = literal_hop_header_name(&expression.lit)
        {
            self.violation(format!(
                "product code outside a residual header owner contains hop-header literal {name:?}"
            ));
        }
        visit::visit_expr_lit(self, expression);
    }

    fn visit_path(&mut self, path: &'ast SynPath) {
        self.inspect_path(path);
        visit::visit_path(self, path);
    }

    fn visit_visibility(&mut self, _visibility: &'ast syn::Visibility) {
        // `pub(crate)` and `pub(in crate::...)` are visibility syntax, not
        // dependencies on crate-local implementation modules.
    }

    fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
        if invocation.path.is_ident("include") {
            self.violation("production include! source is not ownership-audited");
        }
        if self.shared && self.relative == HEADER_HYGIENE_PATH {
            let name = invocation
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if name == "macro_rules" {
                self.violation("shared header hygiene must not define production macros");
            } else if !matches!(name.as_str(), "matches" | "format") {
                self.violation(format!(
                    "shared header hygiene invokes a non-audited macro: {name}"
                ));
            }
        }
        if !self.shared
            && matches!(
                self.relative,
                PRODUCT_FACTS_PATH | PRODUCT_HEADER_ADAPTER_PATH
            )
        {
            let name = invocation
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            let allowed = self.relative == PRODUCT_FACTS_PATH && name == "matches";
            if !allowed {
                self.violation(format!(
                    "owned product header/facts file invokes a non-audited macro: {name}"
                ));
            }
        }
        if !self.shared
            && !product_hop_literal_allowed(&self.call_location())
            && macro_generated_hop_header_name(invocation)
                .is_some_and(|name| HOP_HEADER_NAMES.contains(&name.as_str()))
        {
            self.violation("product macro composes a hop-header name outside its exact owner");
        }
        self.inspect_macro_tokens(invocation.tokens.clone());
        visit::visit_macro(self, invocation);
    }
}

impl HeaderScanner<'_> {
    fn record_function_definition(&mut self, identifier: &str) {
        if HEADER_OPERATIONS.contains(&identifier) {
            let location = self.location();
            self.results
                .operation_definitions
                .entry(identifier.to_owned())
                .or_default()
                .push(location);
            if !self.shared {
                self.violation(format!(
                    "product must not define shared header operation {identifier}"
                ));
            }
        }
        if !self.shared && LEGACY_PRODUCT_HEADER_FUNCTIONS.contains(&identifier) {
            self.violation(format!(
                "obsolete product header function definition is forbidden: {identifier}"
            ));
        }
    }
}

fn called_header_operation(expression: &Expr) -> Option<String> {
    called_path(expression).and_then(|path| {
        path.segments.last().and_then(|segment| {
            let identifier = segment.ident.to_string();
            HEADER_OPERATIONS
                .contains(&identifier.as_str())
                .then_some(identifier)
        })
    })
}

fn called_path(expression: &Expr) -> Option<&SynPath> {
    match expression {
        Expr::Path(path) => Some(&path.path),
        Expr::Group(group) => called_path(&group.expr),
        Expr::Paren(paren) => called_path(&paren.expr),
        _ => None,
    }
}

fn literal_header_name(expression: &Expr) -> Option<String> {
    match expression {
        Expr::Lit(literal) => match &literal.lit {
            syn::Lit::Str(value) => Some(value.value().to_ascii_lowercase()),
            syn::Lit::ByteStr(value) => String::from_utf8(value.value())
                .ok()
                .map(|value| value.to_ascii_lowercase()),
            _ => None,
        },
        Expr::Reference(reference) => literal_header_name(&reference.expr),
        Expr::Group(group) => literal_header_name(&group.expr),
        Expr::Paren(paren) => literal_header_name(&paren.expr),
        _ => None,
    }
}

fn literal_hop_header_name(literal: &syn::Lit) -> Option<String> {
    let name = match literal {
        syn::Lit::Str(value) => value.value().to_ascii_lowercase(),
        syn::Lit::ByteStr(value) => String::from_utf8(value.value()).ok()?.to_ascii_lowercase(),
        _ => return None,
    };
    HOP_HEADER_NAMES.contains(&name.as_str()).then_some(name)
}

fn concatenated_macro_string(invocation: &syn::Macro) -> Option<String> {
    if invocation
        .path
        .segments
        .last()
        .is_none_or(|segment| segment.ident != "concat")
    {
        return None;
    }
    let mut value = String::new();
    let mut saw_literal = false;
    for token in invocation.tokens.clone() {
        match token {
            proc_macro2::TokenTree::Literal(literal) => {
                let literal = syn::parse_str::<syn::Lit>(&literal.to_string()).ok()?;
                match literal {
                    syn::Lit::Str(fragment) => value.push_str(&fragment.value()),
                    syn::Lit::ByteStr(fragment) => {
                        value.push_str(std::str::from_utf8(&fragment.value()).ok()?);
                    }
                    _ => return None,
                }
                saw_literal = true;
            }
            proc_macro2::TokenTree::Punct(punct) if punct.as_char() == ',' => {}
            proc_macro2::TokenTree::Group(_)
            | proc_macro2::TokenTree::Ident(_)
            | proc_macro2::TokenTree::Punct(_) => return None,
        }
    }
    saw_literal.then(|| value.to_ascii_lowercase())
}

fn stringified_macro_identifier(invocation: &syn::Macro) -> Option<String> {
    if invocation
        .path
        .segments
        .last()
        .is_none_or(|segment| segment.ident != "stringify")
    {
        return None;
    }
    let mut tokens = invocation.tokens.clone().into_iter();
    let proc_macro2::TokenTree::Ident(identifier) = tokens.next()? else {
        return None;
    };
    if tokens.next().is_some() {
        return None;
    }
    Some(
        identifier
            .to_string()
            .replace('_', "-")
            .to_ascii_lowercase(),
    )
}

fn macro_generated_hop_header_name(invocation: &syn::Macro) -> Option<String> {
    concatenated_macro_string(invocation).or_else(|| stringified_macro_identifier(invocation))
}

fn operation_allowed_in_product_file(operation: &str, relative: &str) -> bool {
    match operation {
        "sanitize_request_head" | "sanitize_connect_request_head" => {
            relative == PRODUCT_HEADER_ADAPTER_PATH
        }
        "validate_header_projection" => relative == "src/proxy/facts.rs",
        "prepartition_connection_nominations" | "is_prepartition_caller_credential_header" => {
            relative == "src/proxy/facts.rs"
        }
        _ => false,
    }
}

fn operation_allowed_in_product_call(operation: &str, location: &str) -> bool {
    operation_expected_call_locations(operation).contains(&location)
}

fn operation_expected_call_locations(operation: &str) -> &'static [&'static str] {
    match operation {
        "sanitize_request_head" => &["src/proxy/headers.rs::sanitize_product_request"],
        "sanitize_connect_request_head" => {
            &["src/proxy/headers.rs::sanitize_untrusted_connect_ingress_request"]
        }
        "validate_header_projection" => &["src/proxy/facts.rs::validate_raw_ingress_headers"],
        "prepartition_connection_nominations" => &["src/proxy/facts.rs::partition_ingress_headers"],
        "is_prepartition_caller_credential_header" => {
            &["src/proxy/facts.rs::partition_ingress_headers"]
        }
        _ => &[],
    }
}

struct Scanner<'a> {
    relative: &'a str,
    target_pipeline: bool,
    guarded_product: bool,
    results: &'a mut Results,
}

impl Scanner<'_> {
    fn location(&self) -> String {
        self.relative.to_owned()
    }

    fn record_forbidden(&mut self, description: &str, token: &str) {
        if self.guarded_product {
            self.results.product_violations.insert(format!(
                "{}: forbidden {description}: {token}",
                self.relative
            ));
        }
    }

    fn inspect_identifier(&mut self, identifier: &str) {
        let lower = identifier.to_ascii_lowercase();
        let exact = matches!(
            identifier,
            "AllowedRequest"
                | "RequestDecision"
                | "request_decision"
                | "request_header_effects"
                | "response_header_effects"
                | "credential_actions"
                | "allow_upgrades"
                | "AuthoringConfig"
        );
        let policy_state = lower.contains("policysnapshot")
            || lower.contains("policyevaluation")
            || lower.contains("policyoutcome")
            || lower.contains("policyresult")
            || matches!(
                lower.as_str(),
                "policy_snapshot" | "policy_evaluation" | "policy_outcome" | "policy_result"
            );
        let compiled_policy = identifier.starts_with("Compiled") && identifier.ends_with("Policy");
        if exact || policy_state || compiled_policy {
            self.record_forbidden("standalone policy symbol", identifier);
        }
    }

    fn inspect_path(&mut self, path: &SynPath) {
        let segments = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect::<Vec<_>>();
        if segments
            .windows(2)
            .any(|pair| pair[0] == "crate" && pair[1] == "policy")
        {
            self.record_forbidden("product policy import", "crate::policy");
        }
        for segment in segments {
            self.inspect_identifier(&segment);
        }
    }
}

impl<'ast> Visit<'ast> for Scanner<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if excluded_from_production(item_attributes(item)) {
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_expr(&mut self, expression: &'ast Expr) {
        if excluded_from_production(expression_attributes(expression)) {
            return;
        }
        visit::visit_expr(self, expression);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if excluded_from_production(&local.attrs) {
            return;
        }
        visit::visit_local(self, local);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if item.ident == "RequestPipeline" {
            self.results.pipeline_definitions.push(self.location());
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if matches!(
            item.ident.to_string().as_str(),
            "serde_json" | "tokio" | "tracing"
        ) {
            self.results
                .trusted_namespace_shadows
                .insert(format!("{}: local module {}", self.relative, item.ident));
        }
        visit::visit_item_mod(self, item);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let mut bindings = Vec::new();
        collect_use_bindings(&item.tree, Vec::new(), &mut bindings);
        if bindings.iter().any(|binding| {
            binding
                .path
                .windows(2)
                .any(|pair| pair[0] == "crate" && pair[1] == "policy")
        }) {
            self.record_forbidden("product policy import", "crate::policy");
        }
        for binding in bindings {
            if binding.glob {
                self.results.glob_imports.insert(self.location());
            } else if let Some(name) = binding.binding {
                let path = binding.path.join("::");
                if matches!(name.as_str(), "serde_json" | "tokio" | "tracing") && path != name {
                    self.results
                        .trusted_namespace_shadows
                        .insert(format!("{}: use {} as {}", self.relative, path, name));
                }
                self.results
                    .macro_imports
                    .insert((name, path, self.location()));
            }
        }
        visit::visit_item_use(self, item);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        let binding = item
            .rename
            .as_ref()
            .map_or_else(|| item.ident.to_string(), |(_, rename)| rename.to_string());
        if matches!(binding.as_str(), "serde_json" | "tokio" | "tracing") && item.ident != binding {
            self.results.trusted_namespace_shadows.insert(format!(
                "{}: extern crate {} as {}",
                self.relative, item.ident, binding
            ));
        }
        visit::visit_item_extern_crate(self, item);
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if let Some(identifier) = &item.ident {
            self.results
                .macro_definitions
                .insert((identifier.to_string(), self.location()));
        }
        visit::visit_item_macro(self, item);
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        let method = call.method.to_string();
        if method == "decide" && call.args.len() == 2 {
            self.results.decisions.push(self.location());
        }
        if self.target_pipeline {
            let dispatch = match method.as_str() {
                "respond" => Some("terminal response dispatch"),
                "forward" => Some("terminal forward dispatch"),
                "fail_closed" => Some("fail-closed dispatch"),
                _ => None,
            };
            if let Some(dispatch) = dispatch {
                let location = self.location();
                self.results
                    .dispatches
                    .entry(dispatch)
                    .or_default()
                    .push(location);
            }
        }
        if method == "policy" {
            self.record_forbidden("policy accessor", ".policy()");
        }
        self.inspect_identifier(&method);
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
        if expression
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "decide")
        {
            self.results.decisions.push(self.location());
        }
        visit::visit_expr_path(self, expression);
    }

    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        if let syn::Member::Named(identifier) = &field.member {
            self.inspect_identifier(&identifier.to_string());
        }
        visit::visit_expr_field(self, field);
    }

    fn visit_path(&mut self, path: &'ast SynPath) {
        self.inspect_path(path);
        visit::visit_path(self, path);
    }

    fn visit_ident(&mut self, identifier: &'ast proc_macro2::Ident) {
        self.inspect_identifier(&identifier.to_string());
        visit::visit_ident(self, identifier);
    }

    fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
        self.results
            .macro_invocations
            .insert((path_text(&invocation.path), self.location()));
        inspect_macro_tokens(self, invocation.tokens.clone());
        visit::visit_macro(self, invocation);
    }
}

struct UseBinding {
    path: Vec<String>,
    binding: Option<String>,
    glob: bool,
}

fn collect_use_bindings(tree: &UseTree, prefix: Vec<String>, bindings: &mut Vec<UseBinding>) {
    match tree {
        UseTree::Path(path) => {
            let mut next = prefix;
            next.push(path.ident.to_string());
            collect_use_bindings(&path.tree, next, bindings);
        }
        UseTree::Name(name) => {
            let mut path = prefix;
            path.push(name.ident.to_string());
            bindings.push(UseBinding {
                binding: path.last().cloned(),
                path,
                glob: false,
            });
        }
        UseTree::Rename(rename) => {
            let mut path = prefix;
            path.push(rename.ident.to_string());
            bindings.push(UseBinding {
                path,
                binding: Some(rename.rename.to_string()),
                glob: false,
            });
        }
        UseTree::Glob(_) => bindings.push(UseBinding {
            path: prefix,
            binding: None,
            glob: true,
        }),
        UseTree::Group(group) => {
            for item in &group.items {
                collect_use_bindings(item, prefix.clone(), bindings);
            }
        }
    }
}

fn path_text(path: &SynPath) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn inspect_macro_tokens(scanner: &mut Scanner<'_>, tokens: proc_macro2::TokenStream) {
    let tokens = tokens.into_iter().collect::<Vec<_>>();
    for (index, token) in tokens.iter().enumerate() {
        match token {
            proc_macro2::TokenTree::Ident(identifier) => {
                let identifier = identifier.to_string();
                if tokens.get(index + 1).is_some_and(
                    |next| matches!(next, proc_macro2::TokenTree::Punct(punct) if punct.as_char() == '!'),
                ) && tokens
                    .get(index + 2)
                    .is_some_and(|next| matches!(next, proc_macro2::TokenTree::Group(_)))
                {
                    let path = macro_path_from_tokens(&tokens, index);
                    scanner
                        .results
                        .macro_invocations
                        .insert((path, scanner.location()));
                }
                if identifier == "decide" {
                    scanner.results.decisions.push(scanner.location());
                }
                if identifier == "mod" {
                    scanner
                        .results
                        .macro_invocations
                        .insert(("macro-generated-module".to_owned(), scanner.location()));
                }
                scanner.inspect_identifier(&identifier);
            }
            proc_macro2::TokenTree::Group(group) => {
                inspect_macro_tokens(scanner, group.stream());
            }
            proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => {}
        }
    }
}

fn macro_path_from_tokens(tokens: &[proc_macro2::TokenTree], index: usize) -> String {
    let mut segments = match &tokens[index] {
        proc_macro2::TokenTree::Ident(identifier) => vec![identifier.to_string()],
        _ => return String::new(),
    };
    let mut cursor = index;
    while cursor >= 3 {
        let separator = matches!(
            (&tokens[cursor - 2], &tokens[cursor - 1]),
            (
                proc_macro2::TokenTree::Punct(left),
                proc_macro2::TokenTree::Punct(right)
            ) if left.as_char() == ':' && right.as_char() == ':'
        );
        let proc_macro2::TokenTree::Ident(identifier) = &tokens[cursor - 3] else {
            break;
        };
        if !separator {
            break;
        }
        segments.push(identifier.to_string());
        cursor -= 3;
    }
    segments.reverse();
    segments.join("::")
}

fn item_attributes(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(item) => &item.attrs,
        Item::Enum(item) => &item.attrs,
        Item::ExternCrate(item) => &item.attrs,
        Item::Fn(item) => &item.attrs,
        Item::ForeignMod(item) => &item.attrs,
        Item::Impl(item) => &item.attrs,
        Item::Macro(item) => &item.attrs,
        Item::Mod(item) => &item.attrs,
        Item::Static(item) => &item.attrs,
        Item::Struct(item) => &item.attrs,
        Item::Trait(item) => &item.attrs,
        Item::TraitAlias(item) => &item.attrs,
        Item::Type(item) => &item.attrs,
        Item::Union(item) => &item.attrs,
        Item::Use(item) => &item.attrs,
        Item::Verbatim(_) | _ => &[],
    }
}

fn expression_attributes(expression: &Expr) -> &[Attribute] {
    match expression {
        Expr::Array(expression) => &expression.attrs,
        Expr::Assign(expression) => &expression.attrs,
        Expr::Async(expression) => &expression.attrs,
        Expr::Await(expression) => &expression.attrs,
        Expr::Binary(expression) => &expression.attrs,
        Expr::Block(expression) => &expression.attrs,
        Expr::Break(expression) => &expression.attrs,
        Expr::Call(expression) => &expression.attrs,
        Expr::Cast(expression) => &expression.attrs,
        Expr::Closure(expression) => &expression.attrs,
        Expr::Const(expression) => &expression.attrs,
        Expr::Continue(expression) => &expression.attrs,
        Expr::Field(expression) => &expression.attrs,
        Expr::ForLoop(expression) => &expression.attrs,
        Expr::Group(expression) => &expression.attrs,
        Expr::If(expression) => &expression.attrs,
        Expr::Index(expression) => &expression.attrs,
        Expr::Infer(expression) => &expression.attrs,
        Expr::Let(expression) => &expression.attrs,
        Expr::Lit(expression) => &expression.attrs,
        Expr::Loop(expression) => &expression.attrs,
        Expr::Macro(expression) => &expression.attrs,
        Expr::Match(expression) => &expression.attrs,
        Expr::MethodCall(expression) => &expression.attrs,
        Expr::Paren(expression) => &expression.attrs,
        Expr::Path(expression) => &expression.attrs,
        Expr::Range(expression) => &expression.attrs,
        Expr::RawAddr(expression) => &expression.attrs,
        Expr::Reference(expression) => &expression.attrs,
        Expr::Repeat(expression) => &expression.attrs,
        Expr::Return(expression) => &expression.attrs,
        Expr::Struct(expression) => &expression.attrs,
        Expr::Try(expression) => &expression.attrs,
        Expr::TryBlock(expression) => &expression.attrs,
        Expr::Tuple(expression) => &expression.attrs,
        Expr::Unary(expression) => &expression.attrs,
        Expr::Unsafe(expression) => &expression.attrs,
        Expr::While(expression) => &expression.attrs,
        Expr::Yield(expression) => &expression.attrs,
        Expr::Verbatim(_) | _ => &[],
    }
}

fn excluded_from_production(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        if attribute
            .path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "test")
        {
            return true;
        }
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<Meta>()
                .is_ok_and(|meta| evaluate_cfg(&meta, false) == CfgValue::False)
    })
}

fn initialize_active_cfg() -> Result<(), String> {
    if ACTIVE_CFG.get().is_some() {
        return Ok(());
    }
    let mut command = Command::new("rustc");
    command.args(["--print", "cfg"]);
    if let Some(target) = env::var_os("CARGO_BUILD_TARGET").filter(|target| !target.is_empty()) {
        command.arg("--target").arg(target);
    }
    let output = command
        .output()
        .map_err(|error| format!("failed to query active rustc cfg: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "rustc --print cfg failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut cfg = ActiveCfg::default();
    for line in String::from_utf8(output.stdout)
        .map_err(|error| format!("rustc cfg output is not UTF-8: {error}"))?
        .lines()
    {
        if let Some((name, value)) = line.split_once('=') {
            cfg.values
                .entry(name.to_owned())
                .or_default()
                .insert(value.trim_matches('"').to_owned());
        } else if !line.is_empty() {
            cfg.flags.insert(line.to_owned());
        }
    }
    if ACTIVE_CFG.set(cfg).is_err() && ACTIVE_CFG.get().is_none() {
        return Err("active rustc cfg initialization failed".to_owned());
    }
    Ok(())
}

fn active_cfg() -> &'static ActiveCfg {
    ACTIVE_CFG
        .get()
        .expect("active rustc cfg is initialized before scanning")
}

fn excluded_from_test(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("ignore")
            || (attribute.path().is_ident("cfg")
                && attribute
                    .parse_args::<Meta>()
                    .is_ok_and(|meta| evaluate_cfg(&meta, true) == CfgValue::False))
            || cfg_attr_enables(attribute, "ignore", true)
    })
}

fn cfg_attr_enables(attribute: &Attribute, marker: &str, test_enabled: bool) -> bool {
    if !attribute.path().is_ident("cfg_attr") {
        return false;
    }
    let Ok(arguments) = attribute.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
    else {
        return false;
    };
    let mut arguments = arguments.iter();
    let Some(condition) = arguments.next() else {
        return false;
    };
    evaluate_cfg(condition, test_enabled) == CfgValue::True
        && arguments.any(|meta| matches!(meta, Meta::Path(path) if path.is_ident(marker)))
}

fn evaluate_cfg(meta: &Meta, test_enabled: bool) -> CfgValue {
    match meta {
        Meta::Path(path) if path.is_ident("test") => {
            if test_enabled {
                CfgValue::True
            } else {
                CfgValue::False
            }
        }
        Meta::Path(path) => path.get_ident().map_or(CfgValue::Unknown, |identifier| {
            if active_cfg().flags.contains(&identifier.to_string()) {
                CfgValue::True
            } else {
                CfgValue::False
            }
        }),
        Meta::NameValue(value) => {
            let Some(name) = value.path.get_ident().map(ToString::to_string) else {
                return CfgValue::Unknown;
            };
            if name == "feature" {
                return CfgValue::Unknown;
            }
            let Expr::Lit(literal) = &value.value else {
                return CfgValue::Unknown;
            };
            let syn::Lit::Str(value) = &literal.lit else {
                return CfgValue::Unknown;
            };
            if active_cfg()
                .values
                .get(&name)
                .is_some_and(|values| values.contains(&value.value()))
            {
                CfgValue::True
            } else {
                CfgValue::False
            }
        }
        Meta::List(list) => {
            let nested = list
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .unwrap_or_default();
            if list.path.is_ident("not") {
                return nested
                    .first()
                    .map_or(CfgValue::Unknown, |meta| evaluate_cfg(meta, test_enabled))
                    .not();
            }
            if list.path.is_ident("all") {
                let mut saw_unknown = false;
                for value in nested.iter().map(|meta| evaluate_cfg(meta, test_enabled)) {
                    match value {
                        CfgValue::False => return CfgValue::False,
                        CfgValue::Unknown => saw_unknown = true,
                        CfgValue::True => {}
                    }
                }
                return if saw_unknown {
                    CfgValue::Unknown
                } else {
                    CfgValue::True
                };
            }
            if list.path.is_ident("any") {
                let mut saw_unknown = false;
                for value in nested.iter().map(|meta| evaluate_cfg(meta, test_enabled)) {
                    match value {
                        CfgValue::True => return CfgValue::True,
                        CfgValue::Unknown => saw_unknown = true,
                        CfgValue::False => {}
                    }
                }
                return if saw_unknown {
                    CfgValue::Unknown
                } else {
                    CfgValue::False
                };
            }
            CfgValue::Unknown
        }
    }
}

fn production_rust_files(root: &Path, source_root: &str) -> Result<Vec<PathBuf>, String> {
    let mut roots = Vec::new();
    if source_root == "crates" {
        for entry in fs::read_dir(root.join("crates"))
            .map_err(|error| format!("{}: {error}", root.join("crates").display()))?
        {
            let source = entry.map_err(|error| error.to_string())?.path().join("src");
            collect_crate_roots(&source, &mut roots)?;
        }
    } else {
        collect_crate_roots(&root.join(source_root), &mut roots)?;
    }

    let mut files = BTreeSet::new();
    for crate_root in roots {
        collect_module_file(&crate_root, &mut files)?;
    }
    Ok(files.into_iter().collect())
}

fn collect_crate_roots(source: &Path, roots: &mut Vec<PathBuf>) -> Result<(), String> {
    for name in ["lib.rs", "main.rs"] {
        let path = source.join(name);
        if path.is_file() {
            roots.push(path);
        }
    }
    let bin = source.join("bin");
    if bin.is_dir() {
        for entry in fs::read_dir(&bin).map_err(|error| format!("{}: {error}", bin.display()))? {
            let path = entry.map_err(|error| error.to_string())?.path();
            if path.extension().is_some_and(|extension| extension == "rs") {
                roots.push(path);
            }
        }
    }
    Ok(())
}

fn collect_module_file(path: &Path, files: &mut BTreeSet<PathBuf>) -> Result<(), String> {
    if !files.insert(path.to_owned()) {
        return Ok(());
    }
    let source =
        fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let syntax =
        syn::parse_file(&source).map_err(|error| format!("{}: {error}", path.display()))?;
    collect_external_modules(&syntax.items, &module_directory(path)?, files)
}

fn collect_external_modules(
    items: &[Item],
    module_directory: &Path,
    files: &mut BTreeSet<PathBuf>,
) -> Result<(), String> {
    for item in items {
        if excluded_from_production(item_attributes(item)) {
            continue;
        }
        if matches!(item, Item::Macro(invocation) if invocation.mac.path.is_ident("include")) {
            return Err("production include! source is not ownership-audited".to_owned());
        }
        let Item::Mod(module) = item else {
            continue;
        };
        if module.attrs.iter().any(module_path_override) {
            return Err(format!(
                "production module path override is not ownership-audited: {}",
                module.ident
            ));
        }
        if let Some((_, nested)) = &module.content {
            collect_external_modules(
                nested,
                &module_directory.join(module.ident.to_string()),
                files,
            )?;
            continue;
        }
        let flat = module_directory.join(format!("{}.rs", module.ident));
        let nested = module_directory
            .join(module.ident.to_string())
            .join("mod.rs");
        let path = match (flat.is_file(), nested.is_file()) {
            (true, false) => flat,
            (false, true) => nested,
            (true, true) => {
                return Err(format!(
                    "ambiguous module source for {}: {} and {}",
                    module.ident,
                    flat.display(),
                    nested.display()
                ));
            }
            (false, false) => {
                return Err(format!(
                    "production module source is missing for {} under {}",
                    module.ident,
                    module_directory.display()
                ));
            }
        };
        collect_module_file(&path, files)?;
    }
    Ok(())
}

fn module_path_override(attribute: &Attribute) -> bool {
    attribute.path().is_ident("path")
        || (attribute.path().is_ident("cfg_attr")
            && attribute.meta.require_list().is_ok_and(|list| {
                list.tokens
                    .clone()
                    .into_iter()
                    .any(token_tree_contains_path)
            }))
}

fn token_tree_contains_path(token: proc_macro2::TokenTree) -> bool {
    match token {
        proc_macro2::TokenTree::Ident(identifier) => identifier == "path",
        proc_macro2::TokenTree::Group(group) => {
            group.stream().into_iter().any(token_tree_contains_path)
        }
        proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => false,
    }
}

fn module_directory(path: &Path) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("module path has no parent: {}", path.display()))?;
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or_else(|| format!("module path has no UTF-8 stem: {}", path.display()))?;
    if matches!(stem, "lib" | "main" | "mod") {
        Ok(parent.to_owned())
    } else {
        Ok(parent.join(stem))
    }
}

fn scan(root: &Path, source_root: &str) -> Result<Results, String> {
    let mut results = Results::default();
    for path in production_rust_files(root, source_root)? {
        let relative = path
            .strip_prefix(root)
            .map_err(|error| error.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        let source =
            fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let syntax =
            syn::parse_file(&source).map_err(|error| format!("{}: {error}", path.display()))?;
        let target_pipeline = relative == PIPELINE_PATH;
        let guarded_product = GUARDED_PRODUCT_PATHS.contains(&relative.as_str());
        Scanner {
            relative: &relative,
            target_pipeline,
            guarded_product,
            results: &mut results,
        }
        .visit_file(&syntax);
    }
    Ok(results)
}

fn scan_headers(root: &Path, source_root: &str, shared: bool) -> Result<HeaderResults, String> {
    let mut results = HeaderResults::default();
    for path in production_rust_files(root, source_root)? {
        let relative = path
            .strip_prefix(root)
            .map_err(|error| error.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        let source =
            fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let syntax =
            syn::parse_file(&source).map_err(|error| format!("{}: {error}", path.display()))?;
        HeaderScanner {
            relative: &relative,
            shared,
            function: None,
            results: &mut results,
        }
        .visit_file(&syntax);
    }
    Ok(results)
}

fn scan_facts(root: &Path) -> Result<FactResults, String> {
    let mut results = FactResults::default();
    for path in production_rust_files(root, "src")? {
        let relative = path
            .strip_prefix(root)
            .map_err(|error| error.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        let source =
            fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let syntax =
            syn::parse_file(&source).map_err(|error| format!("{}: {error}", path.display()))?;
        FactScanner {
            relative: &relative,
            function: None,
            fact_bindings: BTreeSet::from(["InterceptedRequestFacts".to_owned()]),
            visible_field_bindings: BTreeSet::from(["visible_fields".to_owned()]),
            results: &mut results,
        }
        .visit_file(&syntax);
    }
    Ok(results)
}

fn check_product_facts(root: &Path) -> Result<(), String> {
    for removed in ["src/proxy/facts.rs", "src/proxy/headers.rs"] {
        if root.join(removed).exists() {
            return Err(format!(
                "deleted product request-fact/header owner was restored: {removed}"
            ));
        }
    }
    let mut results = scan_facts(root)?;
    if !results.violations.is_empty() {
        return Err(format!(
            "product request-facts funnel violations:\n{}",
            results
                .violations
                .into_iter()
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }

    results.constructor_calls.sort();
    let expected_constructors = ["src/proxy/private_fields.rs::rebuild_standalone_facts"];
    if results.constructor_calls.as_slice() != expected_constructors {
        return Err(format!(
            "InterceptedRequestFacts must be rebuilt exactly once after private-field partitioning; callers: {}",
            display_locations(&results.constructor_calls)
        ));
    }

    results.visible_field_definitions.sort();
    if results.visible_field_definitions.as_slice() != ["src/proxy/private_fields.rs"] {
        return Err(format!(
            "visible_fields must have exactly one private-field owner; definitions: {}",
            display_locations(&results.visible_field_definitions)
        ));
    }

    results.visible_field_calls.sort();
    if results.visible_field_calls.as_slice()
        != ["src/proxy/private_fields.rs::partition_standalone_private_fields"]
    {
        return Err(format!(
            "visible_fields must run exactly once after private-field partitioning; callers: {}",
            display_locations(&results.visible_field_calls)
        ));
    }

    if !results.into_facts_calls.is_empty() {
        return Err(format!(
            "the deleted product into_facts materializer was restored; callers: {}",
            display_locations(&results.into_facts_calls)
        ));
    }

    println!("product request-facts funnel gate passed");
    Ok(())
}

fn check_shared_headers(root: &Path) -> Result<(), String> {
    if !root.join(HEADER_HYGIENE_PATH).is_file() {
        return Err(format!(
            "shared header hygiene owner is missing: {HEADER_HYGIENE_PATH}"
        ));
    }
    let mut results = scan_headers(root, "crates", true)?;
    let aliases = results.transport_aliases.clone();
    let header_paths = results.header_paths.clone();
    for (location, segments) in header_paths {
        let referenced_alias = match segments.as_slice() {
            [root, rest @ ..] if matches!(root.as_str(), "crate" | "self" | "super") => {
                rest.iter().find(|segment| aliases.contains(*segment))
            }
            [root, ..] => aliases.get(root),
            [] => None,
        };
        if let Some(alias) = referenced_alias {
            results.violations.insert(format!(
                "{location}: shared header hygiene reaches transport through alias {alias}: {}",
                segments.join("::")
            ));
        }
    }
    if !results.violations.is_empty() {
        return Err(format!(
            "shared header hygiene boundary violations:\n{}",
            results
                .violations
                .into_iter()
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    for operation in HEADER_OPERATIONS {
        let locations = results
            .operation_definitions
            .get(*operation)
            .cloned()
            .unwrap_or_default();
        if locations.as_slice() != [HEADER_HYGIENE_PATH] {
            return Err(format!(
                "shared header operation {operation} must have exactly one production definition in {HEADER_HYGIENE_PATH}; definitions: {}",
                display_locations(&locations)
            ));
        }
    }
    for type_name in HEADER_TYPES {
        let locations = results
            .type_definitions
            .get(*type_name)
            .cloned()
            .unwrap_or_default();
        if locations.as_slice() != [HEADER_HYGIENE_PATH] {
            return Err(format!(
                "shared header type {type_name} must have exactly one production definition in {HEADER_HYGIENE_PATH}; definitions: {}",
                display_locations(&locations)
            ));
        }
    }
    println!("shared header hygiene ownership gate passed");
    Ok(())
}

fn check_product_headers(root: &Path) -> Result<(), String> {
    if !root.join(PRODUCT_HEADER_ADAPTER_PATH).is_file() {
        return Err(format!(
            "product header adapter is missing: {PRODUCT_HEADER_ADAPTER_PATH}"
        ));
    }
    if !root.join(PRODUCT_FACTS_PATH).is_file() {
        return Err(format!(
            "product request-facts owner is missing: {PRODUCT_FACTS_PATH}"
        ));
    }
    let results = scan_headers(root, "src", false)?;
    if !results.violations.is_empty() {
        return Err(format!(
            "product header ownership/deletion violations:\n{}",
            results
                .violations
                .into_iter()
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    for (relative, expected) in [
        (PRODUCT_FACTS_PATH, PRODUCT_FACTS_CALLABLES),
        (PRODUCT_HEADER_ADAPTER_PATH, PRODUCT_HEADER_CALLABLES),
    ] {
        let mut actual = results
            .product_callables
            .get(relative)
            .cloned()
            .unwrap_or_default();
        actual.sort();
        if actual != expected {
            return Err(format!(
                "{relative} active production callable inventory changed; expected: {}; actual: {}",
                expected.join(", "),
                display_locations(&actual)
            ));
        }
    }
    for operation in HEADER_OPERATIONS {
        let definitions = results
            .operation_definitions
            .get(*operation)
            .cloned()
            .unwrap_or_default();
        if !definitions.is_empty() {
            return Err(format!(
                "product must not define shared header operation {operation}; definitions: {}",
                display_locations(&definitions)
            ));
        }
        let mut calls = results
            .operation_calls
            .get(*operation)
            .cloned()
            .unwrap_or_default();
        calls.sort();
        let expected = operation_expected_call_locations(operation);
        if calls != expected {
            return Err(format!(
                "shared header operation {operation} must have exactly its active product calls in {}; callers: {}",
                expected.join(", "),
                display_locations(&calls)
            ));
        }
    }
    println!("product shared-header ownership/deletion gate passed");
    Ok(())
}

fn check_shared(root: &Path) -> Result<(), String> {
    let results = scan(root, "crates")?;
    validate_macro_ownership(&results)?;
    for description in [
        "terminal response dispatch",
        "terminal forward dispatch",
        "fail-closed dispatch",
    ] {
        let count = results.dispatches.get(description).map_or(0, Vec::len);
        if count != 1 {
            return Err(format!(
                "shared pipeline must own exactly one {description}; found {count}"
            ));
        }
    }
    if results.decisions.len() != 1 || results.decisions[0] != PIPELINE_PATH {
        return Err(format!(
            "DecisionProvider::decide must have exactly one shared production caller in {PIPELINE_PATH}; call sites: {}",
            display_locations(&results.decisions)
        ));
    }
    if results.pipeline_definitions.len() != 1 || results.pipeline_definitions[0] != PIPELINE_PATH {
        return Err(format!(
            "RequestPipeline must have exactly one shared production definition; definitions: {}",
            display_locations(&results.pipeline_definitions)
        ));
    }
    println!("shared request pipeline ownership gate passed");
    Ok(())
}

fn check_product(root: &Path) -> Result<(), String> {
    if root.join("src/request_pipeline.rs").exists() {
        return Err("obsolete product request_pipeline.rs must be deleted".to_owned());
    }
    let results = scan(root, "src")?;
    validate_macro_ownership(&results)?;
    if !results.product_violations.is_empty() {
        return Err(format!(
            "standalone listener/forwarding ownership violations:\n{}",
            results
                .product_violations
                .into_iter()
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    if !results.decisions.is_empty() {
        return Err(format!(
            "DecisionProvider::decide must have no product production caller; call sites: {}",
            display_locations(&results.decisions)
        ));
    }
    println!("standalone policy ownership gate passed");
    Ok(())
}

fn validate_macro_ownership(results: &Results) -> Result<(), String> {
    let shadowing_imports = results
        .macro_imports
        .iter()
        .filter(|(binding, path, location)| {
            let shadows_safe = SAFE_BARE_MACROS.contains(&binding.as_str());
            let shadows_local = results
                .macro_definitions
                .contains(&(binding.clone(), location.clone()));
            (shadows_safe || shadows_local) && !SAFE_MACRO_IMPORTS.contains(&path.as_str())
        })
        .map(|(binding, path, location)| format!("{location}: use {path} as {binding}"))
        .collect::<Vec<_>>();
    let unaudited = results
        .macro_invocations
        .iter()
        .filter(|(path, location)| {
            let unqualified = !path.contains("::");
            let local = unqualified
                && results
                    .macro_definitions
                    .contains(&(path.clone(), location.clone()));
            let safe = if unqualified {
                SAFE_BARE_MACROS.contains(&path.as_str())
            } else {
                SAFE_QUALIFIED_MACROS.contains(&path.as_str())
            };
            !safe && !local
        })
        .map(|(path, location)| format!("{location}: {path}!"))
        .collect::<Vec<_>>();
    if unaudited.is_empty()
        && shadowing_imports.is_empty()
        && results.glob_imports.is_empty()
        && results.trusted_namespace_shadows.is_empty()
    {
        Ok(())
    } else {
        let mut violations = unaudited;
        violations.extend(shadowing_imports);
        violations.extend(
            results
                .glob_imports
                .iter()
                .map(|location| format!("{location}: glob import")),
        );
        violations.extend(results.trusted_namespace_shadows.iter().cloned());
        Err(format!(
            "production macro is not ownership-audited; add an explicit safe macro or local inspected definition: {}",
            violations.join(", ")
        ))
    }
}

fn inventory(root: &Path, relative: &str) -> Result<(), String> {
    let path = root.join(relative);
    let source =
        fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let syntax =
        syn::parse_file(&source).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut names = BTreeSet::new();
    collect_test_names(&syntax.items, &mut names);
    for name in names {
        println!("{name}");
    }
    Ok(())
}

fn collect_test_names(items: &[Item], names: &mut BTreeSet<String>) {
    for item in items {
        if excluded_from_test(item_attributes(item)) {
            continue;
        }
        match item {
            Item::Fn(function)
                if function.attrs.iter().any(|attribute| {
                    attribute
                        .path()
                        .segments
                        .last()
                        .is_some_and(|segment| segment.ident == "test")
                }) =>
            {
                names.insert(function.sig.ident.to_string());
            }
            Item::Mod(module) => {
                if let Some((_, nested)) = &module.content {
                    collect_test_names(nested, names);
                }
            }
            _ => {}
        }
    }
}

const PLATFORM_CFG_NAMES: &[&str] = &[
    "unix",
    "windows",
    "target_abi",
    "target_arch",
    "target_endian",
    "target_env",
    "target_family",
    "target_feature",
    "target_has_atomic",
    "target_os",
    "target_pointer_width",
    "target_vendor",
];

fn meta_mentions(meta: &Meta, names: &[&str]) -> bool {
    match meta {
        Meta::Path(path) => path
            .get_ident()
            .is_some_and(|identifier| names.contains(&identifier.to_string().as_str())),
        Meta::NameValue(value) => value
            .path
            .get_ident()
            .is_some_and(|identifier| names.contains(&identifier.to_string().as_str())),
        Meta::List(list) => {
            list.path
                .get_ident()
                .is_some_and(|identifier| names.contains(&identifier.to_string().as_str()))
                || list
                    .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    .is_ok_and(|nested| nested.iter().any(|meta| meta_mentions(meta, names)))
        }
    }
}

fn cfg_possibilities_without_test(meta: &Meta) -> (bool, bool) {
    match meta {
        Meta::Path(path) if path.is_ident("test") => (false, true),
        Meta::Path(_) | Meta::NameValue(_) => (true, true),
        Meta::List(list) => {
            let Ok(nested) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return (true, true);
            };
            if list.path.is_ident("all") {
                (
                    nested
                        .iter()
                        .all(|meta| cfg_possibilities_without_test(meta).0),
                    nested
                        .iter()
                        .any(|meta| cfg_possibilities_without_test(meta).1),
                )
            } else if list.path.is_ident("any") {
                (
                    nested
                        .iter()
                        .any(|meta| cfg_possibilities_without_test(meta).0),
                    nested
                        .iter()
                        .all(|meta| cfg_possibilities_without_test(meta).1),
                )
            } else if list.path.is_ident("not") && nested.len() == 1 {
                let (can_be_true, can_be_false) = cfg_possibilities_without_test(&nested[0]);
                (can_be_false, can_be_true)
            } else {
                (true, true)
            }
        }
    }
}

fn cfg_requires_test(meta: &Meta) -> bool {
    !cfg_possibilities_without_test(meta).0
}

fn canonical_meta(meta: &Meta) -> Result<String, String> {
    match meta {
        Meta::Path(path) => Ok(path_text(path)),
        Meta::NameValue(value) => {
            let Expr::Lit(expression) = &value.value else {
                return Err("non-literal cfg value is not platform-inventory-audited".to_owned());
            };
            let literal = match &expression.lit {
                syn::Lit::Str(value) => format!("\"{}\"", value.value()),
                syn::Lit::Bool(value) => value.value.to_string(),
                syn::Lit::Int(value) => value.base10_digits().to_owned(),
                _ => {
                    return Err(
                        "unsupported cfg literal is not platform-inventory-audited".to_owned()
                    );
                }
            };
            Ok(format!("{}={literal}", path_text(&value.path)))
        }
        Meta::List(list) => {
            let nested = list
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .map_err(|error| format!("invalid cfg expression: {error}"))?;
            let values = nested
                .iter()
                .map(canonical_meta)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(format!("{}({})", path_text(&list.path), values.join(",")))
        }
    }
}

fn cfg_attr_effect(arguments: &Punctuated<Meta, Token![,]>) -> Result<(bool, bool), String> {
    let Some(condition) = arguments.first() else {
        return Err("cfg_attr attribute has no condition".to_owned());
    };
    if cfg_requires_test(condition) {
        return Ok((false, false));
    }
    let mut nested_can_gate = false;
    let mut nested_is_platform = false;
    for nested in arguments.iter().skip(1) {
        let Meta::List(list) = nested else {
            continue;
        };
        if list.path.is_ident("cfg") {
            let meta = list
                .parse_args::<Meta>()
                .map_err(|error| format!("invalid nested cfg attribute: {error}"))?;
            if !cfg_requires_test(&meta) {
                nested_can_gate = true;
                nested_is_platform |= meta_mentions(&meta, PLATFORM_CFG_NAMES);
            }
        } else if list.path.is_ident("cfg_attr") {
            let nested_arguments = list
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .map_err(|error| format!("invalid nested cfg_attr attribute: {error}"))?;
            let (can_gate, is_platform) = cfg_attr_effect(&nested_arguments)?;
            nested_can_gate |= can_gate;
            nested_is_platform |= is_platform;
        }
    }
    Ok((
        nested_can_gate,
        nested_is_platform || meta_mentions(condition, PLATFORM_CFG_NAMES),
    ))
}

fn platform_cfg(attributes: &[Attribute]) -> Result<Option<Vec<String>>, String> {
    let mut values = Vec::new();
    for attribute in attributes {
        if attribute.path().is_ident("cfg") {
            let meta = attribute
                .parse_args::<Meta>()
                .map_err(|error| format!("invalid cfg attribute: {error}"))?;
            if cfg_requires_test(&meta) {
                return Ok(None);
            }
            if meta_mentions(&meta, PLATFORM_CFG_NAMES) {
                values.push(canonical_meta(&meta)?);
            }
        } else if attribute.path().is_ident("cfg_attr") {
            let arguments = attribute
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .map_err(|error| format!("invalid cfg_attr attribute: {error}"))?;
            let Some(condition) = arguments.first() else {
                return Err("cfg_attr attribute has no condition".to_owned());
            };
            if cfg_requires_test(condition) {
                continue;
            }
            if cfg_attr_effect(&arguments)?.1 {
                let rendered = arguments
                    .iter()
                    .map(canonical_meta)
                    .collect::<Result<Vec<_>, _>>()?;
                values.push(format!("cfg_attr({})", rendered.join(",")));
            }
        }
    }
    Ok(Some(values))
}

fn combined_platform_cfg(
    inherited: &[String],
    attributes: &[Attribute],
) -> Result<Option<Vec<String>>, String> {
    let Some(mut direct) = platform_cfg(attributes)? else {
        return Ok(None);
    };
    let mut combined = inherited.to_vec();
    combined.append(&mut direct);
    combined.sort();
    combined.dedup();
    Ok(Some(combined))
}

fn is_public(visibility: &syn::Visibility) -> bool {
    matches!(visibility, syn::Visibility::Public(_))
}

fn cfg_text(values: &[String]) -> Option<String> {
    match values {
        [] => None,
        [only] => Some(only.clone()),
        many => Some(format!("all({})", many.join(","))),
    }
}

fn record_platform_api(
    entries: &mut BTreeSet<String>,
    relative: &str,
    kind: &str,
    name: &str,
    signature: &str,
    cfg: &[String],
) {
    if let Some(cfg) = cfg_text(cfg) {
        entries.insert(format!("{cfg}\t{relative}\t{kind}\t{name}\t{signature}"));
    }
}

fn token_text(value: &impl ToTokens) -> String {
    value.to_token_stream().to_string()
}

struct NestedSignatureCfg<'a> {
    inherited: &'a [String],
    values: BTreeSet<Vec<String>>,
    error: Option<String>,
}

impl<'ast> Visit<'ast> for NestedSignatureCfg<'_> {
    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        if self.error.is_some() {
            return;
        }
        match combined_platform_cfg(self.inherited, std::slice::from_ref(attribute)) {
            Ok(Some(cfg)) if !cfg.is_empty() => {
                self.values.insert(cfg);
            }
            Ok(Some(_) | None) => {}
            Err(error) => self.error = Some(error),
        }
    }
}

fn nested_signature_cfgs(
    signature: &syn::Signature,
    inherited: &[String],
) -> Result<BTreeSet<Vec<String>>, String> {
    let mut visitor = NestedSignatureCfg {
        inherited,
        values: BTreeSet::new(),
        error: None,
    };
    visitor.visit_signature(signature);
    if let Some(error) = visitor.error {
        return Err(error);
    }
    Ok(visitor.values)
}

fn nested_generics_cfgs(
    generics: &syn::Generics,
    inherited: &[String],
) -> Result<BTreeSet<Vec<String>>, String> {
    let mut visitor = NestedSignatureCfg {
        inherited,
        values: BTreeSet::new(),
        error: None,
    };
    visitor.visit_generics(generics);
    if let Some(error) = visitor.error {
        return Err(error);
    }
    Ok(visitor.values)
}

fn record_platform_signature(
    entries: &mut BTreeSet<String>,
    relative: &str,
    kind: &str,
    name: &str,
    signature: &syn::Signature,
    item_cfg: &[String],
) -> Result<(), String> {
    let signature_text = token_text(signature);
    record_platform_api(entries, relative, kind, name, &signature_text, item_cfg);
    for cfg in nested_signature_cfgs(signature, item_cfg)? {
        record_platform_api(entries, relative, kind, name, &signature_text, &cfg);
    }
    Ok(())
}

fn use_name(tree: &UseTree) -> String {
    let mut bindings = Vec::new();
    collect_use_bindings(tree, Vec::new(), &mut bindings);
    bindings
        .into_iter()
        .map(|binding| {
            let path = binding.path.join("::");
            if binding.glob {
                format!("{path}::*")
            } else if let Some(name) = binding.binding {
                if path.ends_with(&format!("::{name}")) || path == name {
                    path
                } else {
                    format!("{path} as {name}")
                }
            } else {
                path
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn impl_type_name(ty: &syn::Type) -> Result<String, String> {
    let syn::Type::Path(path) = ty else {
        return Err(
            "platform-conditioned non-path impl type is not conservatively inventoried".to_owned(),
        );
    };
    Ok(path_text(&path.path))
}

fn impl_has_platform_surface(item: &syn::ItemImpl, item_cfg: &[String]) -> Result<bool, String> {
    let trait_impl = item.trait_.is_some();
    if !nested_generics_cfgs(&item.generics, item_cfg)?.is_empty()
        && (trait_impl
            || item.items.iter().any(
                |member| matches!(member, syn::ImplItem::Fn(member) if is_public(&member.vis)),
            ))
    {
        return Ok(true);
    }
    if !item_cfg.is_empty()
        && (trait_impl
            || item.items.iter().any(|member| match member {
                syn::ImplItem::Const(member) => is_public(&member.vis),
                syn::ImplItem::Fn(member) => is_public(&member.vis),
                syn::ImplItem::Type(member) => is_public(&member.vis),
                _ => false,
            }))
    {
        return Ok(true);
    }
    for member in &item.items {
        let (visibility, attributes, signature) = match member {
            syn::ImplItem::Const(member) => (&member.vis, &member.attrs, None),
            syn::ImplItem::Fn(member) => (&member.vis, &member.attrs, Some(&member.sig)),
            syn::ImplItem::Type(member) => (&member.vis, &member.attrs, None),
            _ => continue,
        };
        let trait_binding = trait_impl
            && matches!(
                member,
                syn::ImplItem::Const(_) | syn::ImplItem::Fn(_) | syn::ImplItem::Type(_)
            );
        if !trait_binding && !is_public(visibility) {
            continue;
        }
        if combined_platform_cfg(item_cfg, attributes)?.is_some_and(|cfg| !cfg.is_empty()) {
            return Ok(true);
        }
        if let Some(signature) = signature
            && !nested_signature_cfgs(signature, item_cfg)?.is_empty()
        {
            return Ok(true);
        }
        if let syn::ImplItem::Type(member) = member
            && !nested_generics_cfgs(&member.generics, item_cfg)?.is_empty()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn audit_impl_macros(
    item: &syn::ItemImpl,
    item_cfg: &[String],
    relative: &str,
) -> Result<(), String> {
    let trait_impl = item.trait_.is_some();
    for member in &item.items {
        match member {
            syn::ImplItem::Const(member) if trait_impl || is_public(&member.vis) => {
                audit_nested_macros(member, item_cfg, relative, |visitor, member| {
                    visitor.visit_impl_item_const(member);
                })?;
            }
            syn::ImplItem::Fn(member) if trait_impl || is_public(&member.vis) => {
                audit_nested_macros(member, item_cfg, relative, |visitor, member| {
                    visitor.visit_impl_item_fn(member);
                })?;
            }
            syn::ImplItem::Macro(member) => {
                audit_platform_macro(&member.mac, &member.attrs, item_cfg, relative)?;
            }
            syn::ImplItem::Type(member) if trait_impl || is_public(&member.vis) => {
                audit_nested_macros(member, item_cfg, relative, |visitor, member| {
                    visitor.visit_impl_item_type(member);
                })?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn scan_platform_impl(
    item: &syn::ItemImpl,
    relative: &str,
    item_cfg: &[String],
    entries: &mut BTreeSet<String>,
) -> Result<(), String> {
    audit_impl_macros(item, item_cfg, relative)?;
    if !impl_has_platform_surface(item, item_cfg)? {
        return Ok(());
    }
    audit_nested_macros(item, item_cfg, relative, |visitor, item| {
        visitor.visit_item_impl(item);
    })?;
    let owner = impl_type_name(&item.self_ty)?;
    if let Some((negation, trait_path, _)) = &item.trait_ {
        let trait_name = path_text(trait_path);
        let negation = negation.as_ref().map_or("", |_| "!");
        record_platform_api(
            entries,
            relative,
            "trait-impl",
            &format!("{negation}{trait_name} for {owner}"),
            &format!(
                "impl {} {negation}{} for {}",
                token_text(&item.generics),
                token_text(trait_path),
                token_text(&item.self_ty)
            ),
            item_cfg,
        );
        for cfg in nested_generics_cfgs(&item.generics, item_cfg)? {
            record_platform_api(
                entries,
                relative,
                "trait-impl",
                &format!("{negation}{trait_name} for {owner}"),
                &format!(
                    "impl {} {negation}{} for {}",
                    token_text(&item.generics),
                    token_text(trait_path),
                    token_text(&item.self_ty)
                ),
                &cfg,
            );
        }
    }
    let trait_impl = item.trait_.is_some();
    for member in &item.items {
        match member {
            syn::ImplItem::Const(member) if trait_impl || is_public(&member.vis) => {
                let Some(cfg) = combined_platform_cfg(item_cfg, &member.attrs)? else {
                    continue;
                };
                record_platform_api(
                    entries,
                    relative,
                    "associated-const",
                    &format!("{owner}::{}", member.ident),
                    &token_text(member),
                    &cfg,
                );
            }
            syn::ImplItem::Fn(member) if trait_impl || is_public(&member.vis) => {
                let Some(cfg) = combined_platform_cfg(item_cfg, &member.attrs)? else {
                    continue;
                };
                record_platform_signature(
                    entries,
                    relative,
                    "method",
                    &format!("{owner}::{}", member.sig.ident),
                    &member.sig,
                    &cfg,
                )?;
            }
            syn::ImplItem::Type(member) if trait_impl || is_public(&member.vis) => {
                let Some(cfg) = combined_platform_cfg(item_cfg, &member.attrs)? else {
                    continue;
                };
                record_platform_api(
                    entries,
                    relative,
                    "associated-type",
                    &format!("{owner}::{}", member.ident),
                    &token_text(member),
                    &cfg,
                );
                for nested_cfg in nested_generics_cfgs(&member.generics, &cfg)? {
                    record_platform_api(
                        entries,
                        relative,
                        "associated-type",
                        &format!("{owner}::{}", member.ident),
                        &token_text(member),
                        &nested_cfg,
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn scan_platform_struct(
    item: &syn::ItemStruct,
    relative: &str,
    item_cfg: &[String],
    entries: &mut BTreeSet<String>,
) -> Result<(), String> {
    audit_nested_macros(item, item_cfg, relative, |visitor, item| {
        visitor.visit_item_struct(item);
    })?;
    record_platform_api(
        entries,
        relative,
        "struct",
        &item.ident.to_string(),
        &token_text(item),
        item_cfg,
    );
    for cfg in nested_generics_cfgs(&item.generics, item_cfg)? {
        record_platform_api(
            entries,
            relative,
            "struct",
            &item.ident.to_string(),
            &token_text(item),
            &cfg,
        );
    }
    for field in &item.fields {
        if !is_public(&field.vis) {
            continue;
        }
        let Some(cfg) = combined_platform_cfg(item_cfg, &field.attrs)? else {
            continue;
        };
        let name = field
            .ident
            .as_ref()
            .map_or_else(|| "<tuple-field>".to_owned(), ToString::to_string);
        record_platform_api(
            entries,
            relative,
            "field",
            &format!("{}::{name}", item.ident),
            &token_text(field),
            &cfg,
        );
    }
    Ok(())
}

fn scan_platform_union(
    item: &syn::ItemUnion,
    relative: &str,
    item_cfg: &[String],
    entries: &mut BTreeSet<String>,
) -> Result<(), String> {
    audit_nested_macros(item, item_cfg, relative, |visitor, item| {
        visitor.visit_item_union(item);
    })?;
    record_platform_api(
        entries,
        relative,
        "union",
        &item.ident.to_string(),
        &token_text(item),
        item_cfg,
    );
    for cfg in nested_generics_cfgs(&item.generics, item_cfg)? {
        record_platform_api(
            entries,
            relative,
            "union",
            &item.ident.to_string(),
            &token_text(item),
            &cfg,
        );
    }
    for field in &item.fields.named {
        if !is_public(&field.vis) {
            continue;
        }
        let Some(cfg) = combined_platform_cfg(item_cfg, &field.attrs)? else {
            continue;
        };
        let name = field
            .ident
            .as_ref()
            .map_or_else(|| "<field>".to_owned(), ToString::to_string);
        record_platform_api(
            entries,
            relative,
            "field",
            &format!("{}::{name}", item.ident),
            &token_text(field),
            &cfg,
        );
    }
    Ok(())
}

fn scan_platform_enum(
    item: &syn::ItemEnum,
    relative: &str,
    item_cfg: &[String],
    entries: &mut BTreeSet<String>,
) -> Result<(), String> {
    audit_nested_macros(item, item_cfg, relative, |visitor, item| {
        visitor.visit_item_enum(item);
    })?;
    record_platform_api(
        entries,
        relative,
        "enum",
        &item.ident.to_string(),
        &token_text(item),
        item_cfg,
    );
    for cfg in nested_generics_cfgs(&item.generics, item_cfg)? {
        record_platform_api(
            entries,
            relative,
            "enum",
            &item.ident.to_string(),
            &token_text(item),
            &cfg,
        );
    }
    for variant in &item.variants {
        let Some(cfg) = combined_platform_cfg(item_cfg, &variant.attrs)? else {
            continue;
        };
        record_platform_api(
            entries,
            relative,
            "variant",
            &format!("{}::{}", item.ident, variant.ident),
            &token_text(variant),
            &cfg,
        );
        for (field_index, field) in variant.fields.iter().enumerate() {
            let Some(field_cfg) = combined_platform_cfg(&cfg, &field.attrs)? else {
                continue;
            };
            let field_name = field
                .ident
                .as_ref()
                .map_or_else(|| field_index.to_string(), ToString::to_string);
            record_platform_api(
                entries,
                relative,
                "variant-field",
                &format!("{}::{}::{field_name}", item.ident, variant.ident),
                &token_text(field),
                &field_cfg,
            );
        }
    }
    Ok(())
}

fn scan_platform_trait(
    item: &syn::ItemTrait,
    relative: &str,
    item_cfg: &[String],
    entries: &mut BTreeSet<String>,
) -> Result<(), String> {
    audit_nested_macros(item, item_cfg, relative, |visitor, item| {
        visitor.visit_item_trait(item);
    })?;
    record_platform_api(
        entries,
        relative,
        "trait",
        &item.ident.to_string(),
        &token_text(item),
        item_cfg,
    );
    for cfg in nested_generics_cfgs(&item.generics, item_cfg)? {
        record_platform_api(
            entries,
            relative,
            "trait",
            &item.ident.to_string(),
            &token_text(item),
            &cfg,
        );
    }
    for member in &item.items {
        if let syn::TraitItem::Macro(member) = member {
            audit_platform_macro(&member.mac, &member.attrs, item_cfg, relative)?;
            continue;
        }
        let (kind, name, attributes, signature) = match member {
            syn::TraitItem::Const(member) => (
                "associated-const",
                member.ident.to_string(),
                &member.attrs,
                token_text(member),
            ),
            syn::TraitItem::Fn(member) => (
                "method",
                member.sig.ident.to_string(),
                &member.attrs,
                token_text(&member.sig),
            ),
            syn::TraitItem::Type(member) => (
                "associated-type",
                member.ident.to_string(),
                &member.attrs,
                token_text(member),
            ),
            _ => continue,
        };
        let Some(cfg) = combined_platform_cfg(item_cfg, attributes)? else {
            continue;
        };
        if let syn::TraitItem::Fn(member) = member {
            record_platform_signature(
                entries,
                relative,
                kind,
                &format!("{}::{name}", item.ident),
                &member.sig,
                &cfg,
            )?;
        } else {
            record_platform_api(
                entries,
                relative,
                kind,
                &format!("{}::{name}", item.ident),
                &signature,
                &cfg,
            );
            if let syn::TraitItem::Type(member) = member {
                for nested_cfg in nested_generics_cfgs(&member.generics, &cfg)? {
                    record_platform_api(
                        entries,
                        relative,
                        kind,
                        &format!("{}::{name}", item.ident),
                        &signature,
                        &nested_cfg,
                    );
                }
                audit_nested_macros(member, &cfg, relative, |visitor, member| {
                    visitor.visit_trait_item_type(member);
                })?;
            }
        }
    }
    Ok(())
}

fn simple_platform_item(item: &Item) -> Option<(&syn::Visibility, &'static str, String, String)> {
    match item {
        Item::Const(item) => Some((&item.vis, "const", item.ident.to_string(), token_text(item))),
        Item::ExternCrate(item) => Some((
            &item.vis,
            "extern-crate",
            item.rename
                .as_ref()
                .map_or(&item.ident, |(_, rename)| rename)
                .to_string(),
            token_text(item),
        )),
        Item::Fn(item) => Some((
            &item.vis,
            "fn",
            item.sig.ident.to_string(),
            token_text(&item.sig),
        )),
        Item::Static(item) => Some((
            &item.vis,
            "static",
            item.ident.to_string(),
            token_text(item),
        )),
        Item::TraitAlias(item) => Some((
            &item.vis,
            "trait-alias",
            item.ident.to_string(),
            token_text(item),
        )),
        Item::Type(item) => Some((&item.vis, "type", item.ident.to_string(), token_text(item))),
        Item::Use(item) => Some((&item.vis, "use", use_name(&item.tree), token_text(item))),
        _ => None,
    }
}

const PLATFORM_TARGETS: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
];

const PLATFORM_SEMANTIC_ROWS: &[&str] = &[
    "semantic\tx86_64-unknown-linux-gnu\tpassed\tpublic-api.txt",
    "semantic\taarch64-unknown-linux-gnu\tincomplete-unrun\t-",
    "semantic\taarch64-apple-darwin\tincomplete-unrun\t-",
    "semantic\tx86_64-pc-windows-msvc\tincomplete-unrun\t-",
];

const PLATFORM_PACKAGE_NAMES: &[&str] = &[
    "access-async-contracts",
    "access-execution-context",
    "access-flow",
    "access-flow-conformance",
    "access-flow-relay",
    "access-flow-tls",
    "access-flow-unix",
    "access-identity",
    "access-processor-conformance",
    "access-processor-protocol",
    "access-processor-sdk",
    "access-rpc-framing",
    "access-rpc-session",
    "access-tls-trust",
    "credential-core",
    "http-access-conformance",
    "http-access-mitm",
    "http-access-policy-acl",
    "http-access-redaction",
    "http-access-runtime",
    "http-access-types",
    "http-access-url",
];

#[derive(Default)]
struct TargetCfg {
    flags: BTreeSet<String>,
    values: BTreeMap<String, BTreeSet<String>>,
}

fn pinned_target_cfgs() -> Result<BTreeMap<String, TargetCfg>, String> {
    let toolchain = env::var("PLATFORM_API_RUSTC_TOOLCHAIN")
        .unwrap_or_else(|_| "nightly-2026-07-13".to_owned());
    let mut targets = BTreeMap::new();
    for target in PLATFORM_TARGETS {
        let output = Command::new("rustup")
            .args([
                "run", &toolchain, "rustc", "--print", "cfg", "--target", target,
            ])
            .output()
            .map_err(|error| format!("failed to run pinned rustc for {target}: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "pinned rustc cfg query failed for {target}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let stdout = String::from_utf8(output.stdout)
            .map_err(|error| format!("rustc cfg output for {target} is not UTF-8: {error}"))?;
        let mut cfg = TargetCfg::default();
        for line in stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            if let Some((name, value)) = line.split_once('=') {
                cfg.values
                    .entry(name.to_owned())
                    .or_default()
                    .insert(value.trim_matches('"').to_owned());
            } else {
                cfg.flags.insert(line.to_owned());
            }
        }
        targets.insert((*target).to_owned(), cfg);
    }
    Ok(targets)
}

fn fixed_cfg_value(meta: &Meta, target: &TargetCfg) -> Option<bool> {
    match meta {
        Meta::Path(path) => path.get_ident().and_then(|identifier| {
            let name = identifier.to_string();
            PLATFORM_CFG_NAMES
                .contains(&name.as_str())
                .then(|| target.flags.contains(&name))
        }),
        Meta::NameValue(value) => {
            let identifier = value.path.get_ident()?;
            let name = identifier.to_string();
            if !PLATFORM_CFG_NAMES.contains(&name.as_str()) {
                return None;
            }
            let Expr::Lit(expression) = &value.value else {
                return Some(false);
            };
            let syn::Lit::Str(value) = &expression.lit else {
                return Some(false);
            };
            Some(
                target
                    .values
                    .get(&name)
                    .is_some_and(|values| values.contains(&value.value())),
            )
        }
        Meta::List(_) => None,
    }
}

fn collect_unknown_cfg_atoms(
    meta: &Meta,
    target: &TargetCfg,
    atoms: &mut BTreeSet<String>,
) -> Result<(), String> {
    if fixed_cfg_value(meta, target).is_some() {
        return Ok(());
    }
    if let Meta::List(list) = meta
        && (list.path.is_ident("all")
            || list.path.is_ident("any")
            || list.path.is_ident("not")
            || list.path.is_ident("cfg"))
    {
        let nested = list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .map_err(|error| format!("invalid cfg expression: {error}"))?;
        for nested in &nested {
            collect_unknown_cfg_atoms(nested, target, atoms)?;
        }
        return Ok(());
    }
    atoms.insert(canonical_meta(meta)?);
    Ok(())
}

fn evaluate_cfg_assignment(
    meta: &Meta,
    target: &TargetCfg,
    assignment: &BTreeMap<String, bool>,
) -> Result<bool, String> {
    if let Some(value) = fixed_cfg_value(meta, target) {
        return Ok(value);
    }
    if let Meta::List(list) = meta {
        let nested = list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .map_err(|error| format!("invalid cfg expression: {error}"))?;
        if list.path.is_ident("all") {
            for nested in &nested {
                if !evaluate_cfg_assignment(nested, target, assignment)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        if list.path.is_ident("any") {
            for nested in &nested {
                if evaluate_cfg_assignment(nested, target, assignment)? {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        if list.path.is_ident("not") && nested.len() == 1 {
            return Ok(!evaluate_cfg_assignment(&nested[0], target, assignment)?);
        }
        if list.path.is_ident("cfg") && nested.len() == 1 {
            return evaluate_cfg_assignment(&nested[0], target, assignment);
        }
    }
    assignment
        .get(&canonical_meta(meta)?)
        .copied()
        .ok_or_else(|| "internal cfg assignment is incomplete".to_owned())
}

fn cfg_is_satisfiable(meta: &Meta, target: &TargetCfg) -> Result<bool, String> {
    let mut atoms = BTreeSet::new();
    collect_unknown_cfg_atoms(meta, target, &mut atoms)?;
    if atoms.len() > 16 {
        return Err("cfg expression has too many unknown atoms to audit exactly".to_owned());
    }
    let atoms = atoms.into_iter().collect::<Vec<_>>();
    for bits in 0..(1_u64 << atoms.len()) {
        let assignment = atoms
            .iter()
            .enumerate()
            .map(|(index, atom)| (atom.clone(), bits & (1 << index) != 0))
            .collect::<BTreeMap<_, _>>();
        if evaluate_cfg_assignment(meta, target, &assignment)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn cfg_affects_target(meta: &Meta, target: &TargetCfg) -> Result<bool, String> {
    if let Meta::List(list) = meta
        && list.path.is_ident("cfg_attr")
    {
        let arguments = list
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .map_err(|error| format!("invalid cfg_attr expression: {error}"))?;
        let Some(condition) = arguments.first() else {
            return Err("cfg_attr expression has no condition".to_owned());
        };
        return Ok(arguments.len() > 1 && cfg_is_satisfiable(condition, target)?);
    }
    cfg_is_satisfiable(meta, target)
}

fn affected_targets(cfg: &str, targets: &BTreeMap<String, TargetCfg>) -> Result<String, String> {
    let meta = syn::parse_str::<Meta>(cfg)
        .map_err(|error| format!("cannot parse canonical platform cfg {cfg}: {error}"))?;
    let mut affected = Vec::new();
    for target in PLATFORM_TARGETS {
        let target_cfg = targets
            .get(*target)
            .ok_or_else(|| format!("missing pinned cfg for {target}"))?;
        if cfg_affects_target(&meta, target_cfg)? {
            affected.push(*target);
        }
    }
    if affected.is_empty() {
        Ok("none-supported".to_owned())
    } else {
        Ok(affected.join(","))
    }
}

fn tokens_contain_platform_cfg(tokens: proc_macro2::TokenStream) -> bool {
    let tokens = tokens.into_iter().collect::<Vec<_>>();
    for (index, token) in tokens.iter().enumerate() {
        if let proc_macro2::TokenTree::Group(group) = token
            && tokens_contain_platform_cfg(group.stream())
        {
            return true;
        }
        let proc_macro2::TokenTree::Ident(identifier) = token else {
            continue;
        };
        if identifier != "cfg" && identifier != "cfg_attr" {
            continue;
        }
        let Some(proc_macro2::TokenTree::Group(arguments)) = tokens.get(index + 1) else {
            continue;
        };
        if arguments
            .stream()
            .into_iter()
            .any(token_tree_contains_platform_name)
        {
            return true;
        }
    }
    false
}

fn token_tree_contains_platform_name(token: proc_macro2::TokenTree) -> bool {
    match token {
        proc_macro2::TokenTree::Ident(identifier) => {
            PLATFORM_CFG_NAMES.contains(&identifier.to_string().as_str())
        }
        proc_macro2::TokenTree::Group(group) => group
            .stream()
            .into_iter()
            .any(token_tree_contains_platform_name),
        proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => false,
    }
}

fn tokens_contain_dollar(tokens: proc_macro2::TokenStream) -> bool {
    tokens.into_iter().any(|token| match token {
        proc_macro2::TokenTree::Punct(punctuation) => punctuation.as_char() == '$',
        proc_macro2::TokenTree::Group(group) => tokens_contain_dollar(group.stream()),
        proc_macro2::TokenTree::Ident(_) | proc_macro2::TokenTree::Literal(_) => false,
    })
}

fn attribute_metavariable_can_gate(tokens: proc_macro2::TokenStream) -> bool {
    let tokens = tokens.into_iter().collect::<Vec<_>>();
    let starts_with_metavariable = matches!(
        tokens.first(),
        Some(proc_macro2::TokenTree::Punct(punctuation)) if punctuation.as_char() == '$'
    );
    let is_cfg = matches!(
        tokens.first(),
        Some(proc_macro2::TokenTree::Ident(identifier))
            if identifier == "cfg" || identifier == "cfg_attr"
    );
    starts_with_metavariable
        || (is_cfg
            && tokens.into_iter().any(|token| match token {
                proc_macro2::TokenTree::Group(group) => tokens_contain_dollar(group.stream()),
                proc_macro2::TokenTree::Punct(punctuation) => punctuation.as_char() == '$',
                proc_macro2::TokenTree::Ident(_) | proc_macro2::TokenTree::Literal(_) => false,
            }))
}

fn tokens_contain_attribute_metavariable(tokens: proc_macro2::TokenStream) -> bool {
    let tokens = tokens.into_iter().collect::<Vec<_>>();
    for (index, token) in tokens.iter().enumerate() {
        if let proc_macro2::TokenTree::Group(group) = token
            && tokens_contain_attribute_metavariable(group.stream())
        {
            return true;
        }
        let proc_macro2::TokenTree::Punct(punctuation) = token else {
            continue;
        };
        if punctuation.as_char() != '#' {
            continue;
        }
        let Some(proc_macro2::TokenTree::Group(attribute)) = tokens.get(index + 1) else {
            continue;
        };
        if attribute.delimiter() == proc_macro2::Delimiter::Bracket
            && attribute_metavariable_can_gate(attribute.stream())
        {
            return true;
        }
    }
    false
}

fn macro_is_platform_sensitive(invocation: &syn::Macro) -> bool {
    (invocation.path.is_ident("cfg")
        && invocation
            .tokens
            .clone()
            .into_iter()
            .any(token_tree_contains_platform_name))
        || tokens_contain_platform_cfg(invocation.tokens.clone())
        || tokens_contain_attribute_metavariable(invocation.tokens.clone())
}

fn audit_platform_macro(
    invocation: &syn::Macro,
    attributes: &[Attribute],
    inherited: &[String],
    relative: &str,
) -> Result<(), String> {
    if invocation.path.is_ident("include") {
        return Err(format!(
            "include! source is outside the conservative platform inventory: {relative}"
        ));
    }
    let cfg = combined_platform_cfg(inherited, attributes)?;
    if cfg.is_some_and(|cfg| !cfg.is_empty()) || macro_is_platform_sensitive(invocation) {
        return Err(format!(
            "platform-conditioned macro form is not conservatively inventoried: {relative}:{}",
            path_text(&invocation.path)
        ));
    }
    Ok(())
}

struct NestedMacroAudit<'a> {
    inherited: &'a [String],
    relative: &'a str,
    error: Option<String>,
}

impl<'ast> Visit<'ast> for NestedMacroAudit<'_> {
    fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
        if self.error.is_some() {
            return;
        }
        if let Err(error) = audit_platform_macro(invocation, &[], self.inherited, self.relative) {
            self.error = Some(error);
        }
        syn::visit::visit_macro(self, invocation);
    }
}

fn audit_nested_macros<T>(
    value: &T,
    inherited: &[String],
    relative: &str,
    visit: impl FnOnce(&mut NestedMacroAudit<'_>, &T),
) -> Result<(), String> {
    let mut visitor = NestedMacroAudit {
        inherited,
        relative,
        error: None,
    };
    visit(&mut visitor, value);
    visitor.error.map_or(Ok(()), Err)
}

struct PlatformScanContext<'a> {
    root: &'a Path,
    visited: BTreeSet<String>,
    entries: BTreeSet<String>,
}

fn scan_platform_macro(
    item: &syn::ItemMacro,
    relative: &str,
    item_cfg: &[String],
) -> Result<(), String> {
    audit_platform_macro(&item.mac, &item.attrs, item_cfg, relative)
}

fn module_path_attribute(item: &syn::ItemMod) -> Result<Option<PathBuf>, String> {
    let mut paths = Vec::new();
    for attribute in &item.attrs {
        if attribute.path().is_ident("cfg_attr")
            && attribute.meta.require_list().is_ok_and(|list| {
                list.tokens
                    .clone()
                    .into_iter()
                    .any(token_tree_contains_path)
            })
        {
            return Err(format!(
                "conditional module path override is not conservatively inventoried: {}",
                item.ident
            ));
        }
        if !attribute.path().is_ident("path") {
            continue;
        }
        let Meta::NameValue(value) = &attribute.meta else {
            return Err(format!("invalid module path override: {}", item.ident));
        };
        let Expr::Lit(expression) = &value.value else {
            return Err(format!("non-literal module path override: {}", item.ident));
        };
        let syn::Lit::Str(path) = &expression.lit else {
            return Err(format!("non-string module path override: {}", item.ident));
        };
        paths.push(PathBuf::from(path.value()));
    }
    match paths.as_slice() {
        [] => Ok(None),
        [path] => Ok(Some(path.clone())),
        _ => Err(format!("duplicate module path override: {}", item.ident)),
    }
}

fn conservative_external_module_path(
    item: &syn::ItemMod,
    module_directory: &Path,
    item_cfg: &[String],
) -> Result<PathBuf, String> {
    if let Some(path) = module_path_attribute(item)? {
        if !item_cfg.is_empty() {
            return Err(format!(
                "platform-conditioned module path override is not conservatively inventoried: {}",
                item.ident
            ));
        }
        let path = module_directory.join(path);
        if !path.is_file() {
            return Err(format!("module source is missing: {}", path.display()));
        }
        return Ok(path);
    }
    let flat = module_directory.join(format!("{}.rs", item.ident));
    let nested = module_directory.join(item.ident.to_string()).join("mod.rs");
    match (flat.is_file(), nested.is_file()) {
        (true, false) => Ok(flat),
        (false, true) => Ok(nested),
        (true, true) => Err(format!(
            "ambiguous module source for {}: {} and {}",
            item.ident,
            flat.display(),
            nested.display()
        )),
        (false, false) => Err(format!(
            "production module source is missing for {} under {}",
            item.ident,
            module_directory.display()
        )),
    }
}

fn scan_platform_foreign_mod(
    context: &mut PlatformScanContext<'_>,
    item: &syn::ItemForeignMod,
    relative: &str,
    item_cfg: &[String],
) -> Result<(), String> {
    audit_nested_macros(item, item_cfg, relative, |visitor, item| {
        visitor.visit_item_foreign_mod(item);
    })?;
    let prefix = format!(
        "{}extern {}",
        item.unsafety.as_ref().map_or("", |_| "unsafe "),
        token_text(&item.abi)
    );
    for foreign in &item.items {
        if let syn::ForeignItem::Macro(item) = foreign {
            audit_platform_macro(&item.mac, &item.attrs, item_cfg, relative)?;
            continue;
        }
        let (visibility, attributes, kind, name, signature) = match foreign {
            syn::ForeignItem::Fn(item) => (
                &item.vis,
                &item.attrs,
                "foreign-fn",
                item.sig.ident.to_string(),
                token_text(&item.sig),
            ),
            syn::ForeignItem::Static(item) => (
                &item.vis,
                &item.attrs,
                "foreign-static",
                item.ident.to_string(),
                token_text(item),
            ),
            syn::ForeignItem::Type(item) => (
                &item.vis,
                &item.attrs,
                "foreign-type",
                item.ident.to_string(),
                token_text(item),
            ),
            _ => continue,
        };
        if !is_public(visibility) {
            continue;
        }
        let Some(cfg) = combined_platform_cfg(item_cfg, attributes)? else {
            continue;
        };
        let signature = format!("{prefix} {signature}");
        record_platform_api(
            &mut context.entries,
            relative,
            kind,
            &name,
            &signature,
            &cfg,
        );
        if let syn::ForeignItem::Fn(function) = foreign {
            for nested_cfg in nested_signature_cfgs(&function.sig, &cfg)? {
                record_platform_api(
                    &mut context.entries,
                    relative,
                    kind,
                    &name,
                    &signature,
                    &nested_cfg,
                );
            }
        }
    }
    Ok(())
}

fn scan_platform_module(
    context: &mut PlatformScanContext<'_>,
    item: &syn::ItemMod,
    relative: &str,
    module_directory: &Path,
    item_cfg: &[String],
) -> Result<(), String> {
    if is_public(&item.vis) {
        record_platform_api(
            &mut context.entries,
            relative,
            "mod",
            &item.ident.to_string(),
            &token_text(item),
            item_cfg,
        );
    }
    if let Some((_, nested)) = &item.content {
        scan_platform_items(
            context,
            nested,
            relative,
            &module_directory.join(item.ident.to_string()),
            item_cfg,
        )
    } else {
        let path = conservative_external_module_path(item, module_directory, item_cfg)?;
        scan_platform_file(context, &path, item_cfg)
    }
}

fn scan_simple_platform_item(
    context: &mut PlatformScanContext<'_>,
    item: &Item,
    relative: &str,
    item_cfg: &[String],
) -> Result<bool, String> {
    let Some((visibility, kind, name, signature)) = simple_platform_item(item) else {
        return Ok(false);
    };
    if let Item::Use(item) = item {
        let mut bindings = Vec::new();
        collect_use_bindings(&item.tree, Vec::new(), &mut bindings);
        if is_public(&item.vis) && bindings.iter().any(|binding| binding.glob) {
            return Err(format!(
                "public glob reexport is not conservatively inventoried: {relative}"
            ));
        }
    }
    if !is_public(visibility) {
        return Ok(true);
    }
    audit_nested_macros(item, item_cfg, relative, |visitor, item| {
        visitor.visit_item(item);
    })?;
    if let Item::Fn(function) = item {
        record_platform_signature(
            &mut context.entries,
            relative,
            kind,
            &name,
            &function.sig,
            item_cfg,
        )?;
    } else {
        record_platform_api(
            &mut context.entries,
            relative,
            kind,
            &name,
            &signature,
            item_cfg,
        );
        if let Item::Type(item) = item {
            for cfg in nested_generics_cfgs(&item.generics, item_cfg)? {
                record_platform_api(
                    &mut context.entries,
                    relative,
                    kind,
                    &name,
                    &signature,
                    &cfg,
                );
            }
        }
    }
    Ok(true)
}

fn scan_platform_items(
    context: &mut PlatformScanContext<'_>,
    items: &[Item],
    relative: &str,
    module_directory: &Path,
    inherited: &[String],
) -> Result<(), String> {
    for item in items {
        let Some(item_cfg) = combined_platform_cfg(inherited, item_attributes(item))? else {
            continue;
        };
        if scan_simple_platform_item(context, item, relative, &item_cfg)? {
            continue;
        }
        match item {
            Item::Enum(item) if is_public(&item.vis) => {
                scan_platform_enum(item, relative, &item_cfg, &mut context.entries)?;
            }
            Item::ForeignMod(item) => {
                scan_platform_foreign_mod(context, item, relative, &item_cfg)?;
            }
            Item::Impl(item) => {
                scan_platform_impl(item, relative, &item_cfg, &mut context.entries)?;
            }
            Item::Macro(item) => {
                scan_platform_macro(item, relative, &item_cfg)?;
            }
            Item::Mod(item) => {
                scan_platform_module(context, item, relative, module_directory, &item_cfg)?;
            }
            Item::Struct(item) if is_public(&item.vis) => {
                scan_platform_struct(item, relative, &item_cfg, &mut context.entries)?;
            }
            Item::Trait(item) if is_public(&item.vis) => {
                scan_platform_trait(item, relative, &item_cfg, &mut context.entries)?;
            }
            Item::Union(item) if is_public(&item.vis) => {
                scan_platform_union(item, relative, &item_cfg, &mut context.entries)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn scan_platform_file(
    context: &mut PlatformScanContext<'_>,
    path: &Path,
    inherited: &[String],
) -> Result<(), String> {
    let visit_key = format!("{}\t{}", path.display(), inherited.join(","));
    if !context.visited.insert(visit_key) {
        return Ok(());
    }
    let relative = path
        .strip_prefix(context.root)
        .map_err(|error| error.to_string())?
        .to_string_lossy()
        .replace('\\', "/");
    let source =
        fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let syntax =
        syn::parse_file(&source).map_err(|error| format!("{}: {error}", path.display()))?;
    let Some(file_cfg) = combined_platform_cfg(inherited, &syntax.attrs)? else {
        return Ok(());
    };
    scan_platform_items(
        context,
        &syntax.items,
        &relative,
        &module_directory(path)?,
        &file_cfg,
    )
}

fn platform_library_roots(root: &Path) -> Result<Vec<PathBuf>, String> {
    let semantic_baseline = root.join("public-api.txt");
    let source = fs::read_to_string(&semantic_baseline)
        .map_err(|error| format!("{}: {error}", semantic_baseline.display()))?;
    let mut packages = BTreeSet::new();
    for line in source.lines() {
        let Some(package) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        else {
            continue;
        };
        if package.is_empty() || !packages.insert(package.to_owned()) {
            return Err(format!(
                "{} has an invalid or duplicate package section: {line}",
                semantic_baseline.display()
            ));
        }
    }
    let expected = PLATFORM_PACKAGE_NAMES
        .iter()
        .map(|package| (*package).to_owned())
        .collect::<BTreeSet<_>>();
    if packages != expected {
        return Err(format!(
            "{} must contain exactly the audited package sections; missing: {}; unexpected: {}",
            semantic_baseline.display(),
            display_locations(&expected.difference(&packages).cloned().collect::<Vec<_>>()),
            display_locations(&packages.difference(&expected).cloned().collect::<Vec<_>>())
        ));
    }
    packages
        .into_iter()
        .map(|package| {
            let path = root.join("crates").join(&package).join("src/lib.rs");
            if path.is_file() {
                Ok(path)
            } else {
                Err(format!(
                    "audited library target is missing for package {package}: {}",
                    path.display()
                ))
            }
        })
        .collect()
}

struct PlatformManifest {
    surfaces: BTreeSet<String>,
}

fn read_platform_api_manifest(path: &Path) -> Result<PlatformManifest, String> {
    let source =
        fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut lines = source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    if lines.next() != Some("schema\t1") {
        return Err(format!("{} must declare schema\\t1", path.display()));
    }
    for expected in PLATFORM_SEMANTIC_ROWS {
        if lines.next() != Some(*expected) {
            return Err(format!(
                "{} must declare semantic status: {expected}",
                path.display()
            ));
        }
    }
    let mut surfaces = BTreeSet::new();
    for line in lines {
        if line.split('\t').count() != 7 || !line.starts_with("surface\t") {
            return Err(format!(
                "{} has invalid conservative surface entry: {line}",
                path.display()
            ));
        }
        if !surfaces.insert(line.to_owned()) {
            return Err(format!(
                "{} has duplicate conservative surface entry: {line}",
                path.display()
            ));
        }
    }
    Ok(PlatformManifest { surfaces })
}

fn check_platform_api(root: &Path, manifest_relative: &str) -> Result<(), String> {
    let expected = read_platform_api_manifest(&root.join(manifest_relative))?;
    let mut context = PlatformScanContext {
        root,
        visited: BTreeSet::new(),
        entries: BTreeSet::new(),
    };
    for path in platform_library_roots(root)? {
        scan_platform_file(&mut context, &path, &[])?;
    }
    let target_cfgs = pinned_target_cfgs()?;
    let mut actual = BTreeSet::new();
    for entry in context.entries {
        let columns = entry.split('\t').collect::<Vec<_>>();
        if columns.len() != 5 {
            return Err(format!(
                "internal conservative surface entry is invalid: {entry}"
            ));
        }
        let targets = affected_targets(columns[0], &target_cfgs)?;
        actual.insert(format!(
            "surface\t{targets}\t{}\t{}\t{}\t{}\t{}",
            columns[0], columns[1], columns[2], columns[3], columns[4]
        ));
    }
    if actual != expected.surfaces {
        let missing = expected
            .surfaces
            .difference(&actual)
            .cloned()
            .collect::<Vec<_>>();
        let unreviewed = actual
            .difference(&expected.surfaces)
            .cloned()
            .collect::<Vec<_>>();
        return Err(format!(
            "conservative platform source inventory differs\nmissing from source: {}\nunreviewed in source: {}",
            display_locations(&missing),
            display_locations(&unreviewed)
        ));
    }
    println!(
        "platform policy passed ({} conservative source rows; Linux x86_64 semantic baseline passed via public-api.txt; 3 semantic targets incomplete-unrun)",
        actual.len()
    );
    Ok(())
}

fn display_locations(locations: &[String]) -> String {
    if locations.is_empty() {
        "none".to_owned()
    } else {
        locations.join(", ")
    }
}

fn run() -> Result<(), String> {
    initialize_active_cfg()?;
    let mut arguments = env::args().skip(1);
    let mode = arguments.next().ok_or_else(|| {
        "usage: pipeline-ownership-check <shared|product|header-shared|header-product|fact-product|inventory|platform-api> <root> [path]".to_owned()
    })?;
    let root = arguments
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| "missing repository root".to_owned())?;
    match mode.as_str() {
        "shared" => check_shared(&root),
        "product" => check_product(&root),
        "header-shared" => check_shared_headers(&root),
        "header-product" => check_product_headers(&root),
        "fact-product" => check_product_facts(&root),
        "inventory" => {
            let path = arguments
                .next()
                .ok_or_else(|| "missing inventory path".to_owned())?;
            inventory(&root, &path)
        }
        "platform-api" => {
            let path = arguments
                .next()
                .ok_or_else(|| "missing platform API manifest path".to_owned())?;
            check_platform_api(&root, &path)
        }
        _ => Err(format!("unknown mode: {mode}")),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_fact_source(relative: &str, source: &str) -> FactResults {
        initialize_active_cfg().expect("active cfg initializes");
        let syntax = syn::parse_file(source).expect("test source parses");
        let mut results = FactResults::default();
        FactScanner {
            relative,
            function: None,
            fact_bindings: BTreeSet::from(["InterceptedRequestFacts".to_owned()]),
            visible_field_bindings: BTreeSet::from(["visible_fields".to_owned()]),
            results: &mut results,
        }
        .visit_file(&syntax);
        results
    }

    #[test]
    fn fact_scanner_excludes_test_only_associated_and_trait_methods() {
        let results = scan_fact_source(
            "src/standalone_policy_provider.rs",
            r"
                struct Escape;
                impl Escape {
                    #[cfg(test)]
                    fn associated() { InterceptedRequestFacts::new(); }
                }
                trait TraitEscape {
                    #[cfg(test)]
                    fn method() { visible_fields(); }
                }
            ",
        );
        assert!(results.violations.is_empty(), "{:?}", results.violations);
        assert_eq!(results.constructor_calls, Vec::<String>::new());
        assert_eq!(results.visible_field_calls, Vec::<String>::new());
    }

    #[test]
    fn fact_scanner_rejects_active_associated_fact_constructor() {
        let results = scan_fact_source(
            "src/standalone_policy_provider.rs",
            r"
                struct Escape;
                impl Escape {
                    fn associated() { InterceptedRequestFacts::new(); }
                }
            ",
        );
        assert!(results.violations.iter().any(|violation| {
            violation.contains("InterceptedRequestFacts::new must remain inside")
        }));
    }

    #[test]
    fn header_scanner_classifies_active_fact_callables_by_kind() {
        initialize_active_cfg().expect("active cfg initializes");
        let syntax = syn::parse_file(
            r"
                fn free_helper() {}
                struct Escape;
                impl Escape {
                    fn associated_helper() {}
                    #[cfg(any())]
                    fn inactive_helper() {}
                }
                trait TraitEscape { fn trait_helper(); }
            ",
        )
        .expect("test source parses");
        let mut results = HeaderResults::default();
        HeaderScanner {
            relative: PRODUCT_FACTS_PATH,
            shared: false,
            function: None,
            results: &mut results,
        }
        .visit_file(&syntax);
        let mut callables = results
            .product_callables
            .remove(PRODUCT_FACTS_PATH)
            .expect("facts callables recorded");
        callables.sort();
        assert_eq!(
            callables,
            [
                "associated:associated_helper",
                "free:free_helper",
                "trait:trait_helper",
            ]
        );
    }
}
