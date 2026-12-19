use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub struct Extensions {
    map: Arc<Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>>,
}

impl Extensions {
    pub fn get_or_init<T: Send + Sync + 'static>(&self, init: impl FnOnce() -> T) -> Arc<T> {
        let value = {
            let mut map = self.map.lock().unwrap_or_else(|err| err.into_inner());
            map.entry(TypeId::of::<T>())
                .or_insert_with(|| Arc::new(init()) as Arc<dyn Any + Send + Sync>)
                .clone()
        };
        value
            .downcast::<T>()
            .unwrap_or_else(|_| unreachable!("extension map is keyed by TypeId"))
    }

    pub fn get<T: Default + Send + Sync + 'static>(&self) -> Arc<T> {
        self.get_or_init(T::default)
    }
}
