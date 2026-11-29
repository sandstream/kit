export const TRIVY_OFFLINE_ENV = {
  TRIVY_SKIP_VERSION_CHECK: "true",
  TRIVY_DISABLE_TELEMETRY: "true",
};

export const TRIVY_OFFLINE_CONFIG_ARGS = [
  "--skip-check-update",
  "--skip-version-check",
  "--disable-telemetry",
  "--cache-backend=memory",
  "--enable-modules=",
  // The Terraform analyzer can fetch missing modules even in offline scan mode.
  "--misconfig-scanners=azure-arm,cloudformation,dockerfile,helm,kubernetes,ansible",
  "--raw-config-scanners=",
];

export const TRIVY_OFFLINE_FS_ARGS = [
  ...TRIVY_OFFLINE_CONFIG_ARGS,
  "--offline-scan",
  "--skip-db-update",
  "--skip-java-db-update",
  "--skip-vex-repo-update",
  "--server=",
  "--vex=",
  "--sbom-sources=",
];
