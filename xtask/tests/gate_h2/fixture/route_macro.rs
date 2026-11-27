extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro]
pub fn emit_forbidden(_: TokenStream) -> TokenStream {
    "pub fn generated_proc() { crate::model::Concept::load_from_store(); }"
        .parse()
        .unwrap()
}
