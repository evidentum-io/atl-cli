//! The verification draws no randomness. Anything that asks for it is refused instead of being
//! handed bytes from the host.

#[cfg(target_arch = "wasm32")]
const fn refuse(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(refuse);
