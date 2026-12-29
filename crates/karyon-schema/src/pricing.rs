use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub cached_input_tokens: u64,
    pub output_tokens: u64,
}

impl TokenUsage {
    pub const fn new(input_tokens: u64, cached_input_tokens: u64, output_tokens: u64) -> Self {
        Self {
            input_tokens,
            cached_input_tokens,
            output_tokens,
        }
    }
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ModelPrice {
    pub input_usd_per_million: f64,
    pub cached_input_usd_per_million: f64,
    pub output_usd_per_million: f64,
}

#[derive(Serialize, Deserialize, JsonSchema, ToSchema, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PricingCatalog {
    pub version: String,
    pub models: BTreeMap<String, ModelPrice>,
    pub fallback: ModelPrice,
}

impl PricingCatalog {
    pub fn default_catalog() -> Self {
        let mut models = BTreeMap::new();
        models.insert(
            "claude-sonnet-5-5".to_owned(),
            ModelPrice {
                input_usd_per_million: 3.0,
                cached_input_usd_per_million: 0.3,
                output_usd_per_million: 15.0,
            },
        );
        models.insert(
            "claude-opus-4-6".to_owned(),
            ModelPrice {
                input_usd_per_million: 15.0,
                cached_input_usd_per_million: 1.5,
                output_usd_per_million: 75.0,
            },
        );
        models.insert(
            "gpt-5".to_owned(),
            ModelPrice {
                input_usd_per_million: 2.5,
                cached_input_usd_per_million: 0.25,
                output_usd_per_million: 10.0,
            },
        );
        Self {
            version: "2026-11-v1".to_owned(),
            models,
            fallback: ModelPrice {
                input_usd_per_million: 5.0,
                cached_input_usd_per_million: 0.5,
                output_usd_per_million: 20.0,
            },
        }
    }

    pub fn estimate_usd(&self, model: &str, usage: &TokenUsage) -> f64 {
        let p = self.models.get(model).unwrap_or(&self.fallback);
        let input = (usage.input_tokens as f64) * p.input_usd_per_million / 1_000_000.0;
        let cached =
            (usage.cached_input_tokens as f64) * p.cached_input_usd_per_million / 1_000_000.0;
        let output = (usage.output_tokens as f64) * p.output_usd_per_million / 1_000_000.0;
        input + cached + output
    }

    pub fn estimate_micro_usd(&self, model: &str, usage: &TokenUsage) -> u64 {
        let usd = self.estimate_usd(model, usage);
        if usd <= 0.0 {
            0
        } else {
            (usd * 1_000_000.0).ceil() as u64
        }
    }
}
