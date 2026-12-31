#![forbid(unsafe_code)]

pub mod impairment;
pub mod phase3_gates;
pub mod relay_proc;
pub mod scenarios;
pub mod workload;

pub use impairment::{
    CtmcGilbertElliott, ImpairedAsyncUdpSocket, ImpairmentConfig, LossModel, NetemUdpProxy,
    StepBandwidthPhase, measure_timer_jitter_p99_us,
};
pub use phase3_gates::run_phase3_gate_suite;
pub use relay_proc::{ExternalRelayHarness, ExternalRelayProfile, RelayHarnessError};
pub use scenarios::{
    BenchReport, GateResult, GateSuite, ModeBNodeAggConfig, ModeBNodeAggReport, run_mode_a_suite,
    run_mode_b_node_agg,
};
pub use workload::{MixedWorkloadConfig, MixedWorkloadMetrics, run_mixed_workload};
