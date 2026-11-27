pub struct Concept;

pub trait StoreRead {
    fn load_via_trait();
}

impl Concept {
    pub fn self_case() {
        Self::load_from_store(); // R4 self
    }
}

pub struct Legal;

impl Legal {
    fn make() {}

    pub fn control() {
        Legal::make(); // same-file inherent control
    }
}
