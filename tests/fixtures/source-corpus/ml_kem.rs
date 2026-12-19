use ml_kem::{Decapsulate, Encapsulate, Generate, KeyExport, TryKeyInit};

let dk = ml_kem::DecapsulationKey::<MlKem768>::try_generate_from_rng(&mut rng)?;
