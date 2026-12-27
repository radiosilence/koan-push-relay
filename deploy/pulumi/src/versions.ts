/**
 * The version this package deploys: the relay crate's version, and the
 * package's own. The relay and the package that deploys it ship together, so
 * one number says exactly which build a pin gets. CI refuses a build where
 * `crates/koan-push-relay/Cargo.toml`, `package.json` and this disagree.
 */
export const APP_VERSION = "0.1.10";

export const VERSIONS = {
  relay: `ghcr.io/radiosilence/koan-push-relay:v${APP_VERSION}`,
  alpine: "alpine:3.24",
} as const;
