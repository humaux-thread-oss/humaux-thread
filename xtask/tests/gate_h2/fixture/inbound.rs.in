use crate::model::{Concept, StoreRead};

pub fn local_inherent() {
    struct Local;
    impl Local {
        fn make() {}
    }
    Local::make(); // R4 local inherent
}

pub fn trait_value() {
    let invoke = Concept::load_via_trait; // R4 trait function value
    invoke();
}

pub fn nested_module() {
    mod local {
        pub fn run() {
            crate::model::Concept::load_from_store(); // R4 cross-file in block module
        }
    }
    local::run();
}

pub fn block_alias() {
    type Alias = crate::model::Concept;
    Alias::load_from_store(); // R4 block alias
}

fn generic<T: StoreRead>() {
    T::load_via_trait(); // R4 bound trait
}

pub fn instantiate() {
    generic::<Concept>();
}

macro_rules! generated {
    () => {
        crate::model::Concept::load_from_store()
    };
}

#[cfg(gate_route)]
pub fn active_macro() {
    generated!();
}

#[cfg(not(gate_route))]
pub fn inactive_cfg() {
    Concept::load_from_store();
}

#[cfg(gate_route)]
route_macro::emit_forbidden!();

#[cfg(gate_route)]
include!("included.rs");
