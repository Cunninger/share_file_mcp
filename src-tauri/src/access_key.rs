use std::sync::{Arc, RwLock};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use keyring::{Entry, Error};

const SERVICE_NAME: &str = "share-file-mcp";
const ENTRY_NAME: &str = "remote-access-key";

#[derive(Clone)]
pub struct AccessKeyState(Arc<RwLock<String>>);

impl AccessKeyState {
    pub fn new(key: String) -> Self {
        Self(Arc::new(RwLock::new(key)))
    }

    pub fn current(&self) -> String {
        self.0.read().unwrap().clone()
    }
}

#[derive(Clone)]
pub struct AccessKeyManager {
    entry: Arc<Entry>,
    state: AccessKeyState,
}

impl AccessKeyManager {
    pub fn load() -> keyring::Result<Self> {
        let entry = Arc::new(Entry::new(SERVICE_NAME, ENTRY_NAME)?);
        let current_key = match entry.get_password() {
            Ok(key) => key,
            Err(Error::NoEntry) => {
                let key = generate_key();
                entry.set_password(&key)?;
                key
            }
            Err(error) => return Err(error),
        };

        Ok(Self {
            entry,
            state: AccessKeyState::new(current_key),
        })
    }

    pub fn current(&self) -> String {
        self.state.current()
    }

    pub fn state(&self) -> AccessKeyState {
        self.state.clone()
    }

    pub fn rotate(&self) -> keyring::Result<String> {
        let mut current_key = self.state.0.write().unwrap();
        let next_key = generate_key();
        self.entry.set_password(&next_key)?;
        *current_key = next_key.clone();
        Ok(next_key)
    }
}

fn generate_key() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}
