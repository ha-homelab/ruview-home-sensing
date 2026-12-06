# First-attempt boot selection: ESP-IDF 5.4.5

The immutable firmware builder is
`espressif/idf:v5.4.5@sha256:37aa8dd680b6ed4b9865b9e64f755d57fc1bda542a213932443217a7596aefa7`.
The upstream `v5.4.5` tag resolves to commit
`5e2c8faca4791cfcd64457a26109ab64b2c7dfc4`. The executor requires that actual
builder revision, exported source bytes, successful build evidence and exact
bootloader/table/sdkconfig hashes; it does not infer them from a tag.

The 2026-12-06 source review compared the three files below with the reviewed
5.4.4 reference. `bootloader_utility.c` gains an unmap on partition-table
verification failure and L1 invalidation for `SOC_CACHE_INTERNAL_MEM_VIA_L1CACHE`
targets, which ESP32-S3 does not select. `bootloader_common_loader.c` adds
secure-boot fast-wake retain-memory guards and header corrections. Both erased
OTA selection entries still carry sequence `UINT32_MAX`, and the reviewed
no-factory, erased-OTA-data first-attempt rule is unchanged. A receipt from the
previous builder cannot be reused for this version.

Primary sources, retained unchanged under `boot-rule-reference/` with their
Apache-2.0 license, are inspection data and are never compiled by fleet tooling:

- [bootloader_common_loader.c](https://github.com/espressif/esp-idf/blob/5e2c8faca4791cfcd64457a26109ab64b2c7dfc4/components/bootloader_support/src/bootloader_common_loader.c),
  SHA-256 `4fa6c2e2f7a85845884e39bbc2acc2a3992a5c9f12283f835c9368e9c8d03c59`.
- [bootloader_utility.c](https://github.com/espressif/esp-idf/blob/5e2c8faca4791cfcd64457a26109ab64b2c7dfc4/components/bootloader_support/src/bootloader_utility.c),
  SHA-256 `5ada861a986b439c11932a1f98774684c15895e3df363ded1981253336e16b52`.
- [bootloader_start.c](https://github.com/espressif/esp-idf/blob/5e2c8faca4791cfcd64457a26109ab64b2c7dfc4/components/bootloader/subproject/main/bootloader_start.c),
  SHA-256 `b9be53d67dd3b319f8bba3474e605e6cf867e11515240e79cd7282e4a7c7a08f`.

The reviewed branch is narrow. Both erased OTA selection entries have sequence
`UINT32_MAX`, so `bootloader_common_ota_select_invalid` rejects them. With
anti-rollback disabled and no factory application, the utility chooses index 0.
The exact six-partition table maps that to `ota_0` at `0x20000`; image loading
first tries that partition. Factory-reset, test-application and validation-skip
overrides are excluded by the executor, alongside the planner's existing security
and rollback configuration restrictions.

This proves the first attempted partition under the reviewed source/configuration,
not physical boot success. If image verification/loading fails, the bootloader
can try other partitions. On successful loading from initial erased metadata,
`set_actual_ota_seq` writes an actual sequence and valid state to OTA data.
Therefore full write/complement verification happens **before** the separate
explicit first boot. Later OTA metadata and NVS changes cannot be compared to
the pre-boot image as if they were unchanged.

The inactive application is not prepared or qualified, and automatic bootloader
rollback remains disabled. Retained reference files are not evidence that a
particular executable used them: review the actual builder source and artifact
receipt before creating the private executor wrapper. Tests use synthetic flash
and mocked image inspection; no installed-board qualification follows.
