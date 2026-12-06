# Changelog

## [1.5.2](https://github.com/groundsgg/service-permissions/compare/v1.5.1...v1.5.2) (2026-12-06)


### Bug Fixes

* **permissions:** bound unfinished snapshot loads ([dcb60d7](https://github.com/groundsgg/service-permissions/commit/dcb60d71319441c6c6ff84a20c401f3d4afedcb7))

## [1.5.1](https://github.com/groundsgg/service-permissions/compare/v1.5.0...v1.5.1) (2026-11-02)


### Bug Fixes

* **native:** support Core identity synchronization events ([#117](https://github.com/groundsgg/service-permissions/issues/117)) ([f932995](https://github.com/groundsgg/service-permissions/commit/f932995561313af735f90bb9316870a0f5228a7d))

## [1.5.0](https://github.com/groundsgg/service-permissions/compare/v1.4.1...v1.5.0) (2026-11-01)


### Features

* **permissions:** add portable native runtime and reusable CI ([#114](https://github.com/groundsgg/service-permissions/issues/114)) ([536ec71](https://github.com/groundsgg/service-permissions/commit/536ec714da96df2c5d88ccfa4bf39d4a24613819))

## [1.4.1](https://github.com/groundsgg/service-permissions/compare/v1.4.0...v1.4.1) (2026-10-17)


### Bug Fixes

* **permissions:** notify online runtimes after direct grant changes ([#110](https://github.com/groundsgg/service-permissions/issues/110)) ([ec99b72](https://github.com/groundsgg/service-permissions/commit/ec99b72f261bbd96349e988e24cb25721addcf59))

## [1.4.0](https://github.com/groundsgg/service-permissions/compare/v1.3.1...v1.4.0) (2026-10-17)


### Features

* **db:** run Flyway on a direct migrations datasource ([#108](https://github.com/groundsgg/service-permissions/issues/108)) ([21f2007](https://github.com/groundsgg/service-permissions/commit/21f2007466c6db83e8b86dd449da17911857fb18))

## [1.3.1](https://github.com/groundsgg/service-permissions/compare/v1.3.0...v1.3.1) (2026-10-17)


### Bug Fixes

* **build:** resolve dependencies through the runner mirror in Docker builds ([#99](https://github.com/groundsgg/service-permissions/issues/99)) ([5da849d](https://github.com/groundsgg/service-permissions/commit/5da849d3a9342b995fa9ac3957b2f1bd75fd7bcc))
* remove the snapshot pool deadlock and cache snapshots for cross-region DB access ([#106](https://github.com/groundsgg/service-permissions/issues/106)) ([36eee39](https://github.com/groundsgg/service-permissions/commit/36eee3988c3c0e7e772b5885383388efc70d838a))
* **runtime:** accept suffix wildcard catalog entries ([#104](https://github.com/groundsgg/service-permissions/issues/104)) ([94568d8](https://github.com/groundsgg/service-permissions/commit/94568d89f7cc525a9518caa2401a91e3bc973b3b))

## [1.3.0](https://github.com/groundsgg/service-permissions/compare/v1.2.0...v1.3.0) (2026-08-04)


### Features

* **metrics:** expose the Agroal connection-pool gauges ([#76](https://github.com/groundsgg/service-permissions/issues/76)) ([1807a64](https://github.com/groundsgg/service-permissions/commit/1807a64bd0e0e7d73d202b7c7281be56cc886740))

## [1.2.0](https://github.com/groundsgg/service-permissions/compare/v1.1.1...v1.2.0) (2026-07-30)


### Features

* **permissions:** support scheduled grant activation ([#72](https://github.com/groundsgg/service-permissions/issues/72)) ([97ec8ae](https://github.com/groundsgg/service-permissions/commit/97ec8aeb5c4044c57ce9b75c6a3611f8f639c0f4))

## [1.1.1](https://github.com/groundsgg/service-permissions/compare/v1.1.0...v1.1.1) (2026-07-29)


### Bug Fixes

* **identity:** match events by realm name ([#67](https://github.com/groundsgg/service-permissions/issues/67)) ([732abbe](https://github.com/groundsgg/service-permissions/commit/732abbed97edbea71907d3df04ae434a48ad2a01))

## [1.1.0](https://github.com/groundsgg/service-permissions/compare/v1.0.2...v1.1.0) (2026-07-29)


### Features

* **permissions:** publish live snapshot invalidations ([#65](https://github.com/groundsgg/service-permissions/issues/65)) ([05672ca](https://github.com/groundsgg/service-permissions/commit/05672caf371cb2b5f0a325fd4b95a4929d6562c6))

## [1.0.2](https://github.com/groundsgg/service-permissions/compare/v1.0.1...v1.0.2) (2026-07-28)


### Bug Fixes

* authorize project viewer reads ([#62](https://github.com/groundsgg/service-permissions/issues/62)) ([5372087](https://github.com/groundsgg/service-permissions/commit/5372087eb7514d66c947aa1f436526d4537f8586))

## [1.0.1](https://github.com/groundsgg/service-permissions/compare/v1.0.0...v1.0.1) (2026-07-26)


### Bug Fixes

* **ci:** isolate OpenAPI snapshot generation ([#60](https://github.com/groundsgg/service-permissions/issues/60)) ([c6db1a6](https://github.com/groundsgg/service-permissions/commit/c6db1a6a906ed5af476af15e1fe99f62969f3c34))

## [1.0.0](https://github.com/groundsgg/service-permissions/compare/v0.12.0...v1.0.0) (2026-07-26)


### ⚠ BREAKING CHANGES

* replace permissions gRPC runtime with REST ([#59](https://github.com/groundsgg/service-permissions/issues/59))

### Features

* **auth:** secure environment permission transfers ([#56](https://github.com/groundsgg/service-permissions/issues/56)) ([ed5e0c9](https://github.com/groundsgg/service-permissions/commit/ed5e0c9e6741237cd564110f4751a088a4e50390))
* replace permissions gRPC runtime with REST ([#59](https://github.com/groundsgg/service-permissions/issues/59)) ([b7fe991](https://github.com/groundsgg/service-permissions/commit/b7fe991456a90b3729a84c40b878cbef220b862a))

## [0.12.0](https://github.com/groundsgg/service-permissions/compare/v0.11.1...v0.12.0) (2026-07-24)


### Features

* **scope:** add an ENVIRONMENT scope for per-deployment grants ([#54](https://github.com/groundsgg/service-permissions/issues/54)) ([e4e3cbb](https://github.com/groundsgg/service-permissions/commit/e4e3cbb08b1d6615f85d0aec316b424126c871f4))

## [0.11.1](https://github.com/groundsgg/service-permissions/compare/v0.11.0...v0.11.1) (2026-07-24)


### Bug Fixes

* **players:** expose effective permission counts ([#52](https://github.com/groundsgg/service-permissions/issues/52)) ([f71defa](https://github.com/groundsgg/service-permissions/commit/f71defa0cb142adc312273d840a1f97cf2961c28))

## [0.11.0](https://github.com/groundsgg/service-permissions/compare/v0.10.0...v0.11.0) (2026-07-22)


### Features

* add Minecraft permission audit API ([#46](https://github.com/groundsgg/service-permissions/issues/46)) ([2f3a233](https://github.com/groundsgg/service-permissions/commit/2f3a233c55634b777640bf528805107beb5135e1))

## [0.10.0](https://github.com/groundsgg/service-permissions/compare/v0.9.0...v0.10.0) (2026-07-17)


### Features

* **permissions:** add explicit external player lookup ([#44](https://github.com/groundsgg/service-permissions/issues/44)) ([ec1cf72](https://github.com/groundsgg/service-permissions/commit/ec1cf72d6189e38eb21c48956e7fa12ad40efbb6))

## [0.9.0](https://github.com/groundsgg/service-permissions/compare/v0.8.0...v0.9.0) (2026-07-17)


### Features

* **permissions:** add server-side permission table pagination ([#42](https://github.com/groundsgg/service-permissions/issues/42)) ([7540891](https://github.com/groundsgg/service-permissions/commit/7540891bed211dd7a1119f984e9423a86a8ca85a))

## [0.8.0](https://github.com/groundsgg/service-permissions/compare/v0.7.0...v0.8.0) (2026-07-15)


### Features

* **identity:** authenticate NATS with rotating token ([#38](https://github.com/groundsgg/service-permissions/issues/38)) ([eabb279](https://github.com/groundsgg/service-permissions/commit/eabb279f13f296afd044278866539fb46ebc06de))

## [0.7.0](https://github.com/groundsgg/service-permissions/compare/v0.6.1...v0.7.0) (2026-07-14)


### Features

* add player identity projection and management APIs ([#34](https://github.com/groundsgg/service-permissions/issues/34)) ([8a2df5b](https://github.com/groundsgg/service-permissions/commit/8a2df5b78bf2c187ccf2fbbe42b5a0d590a3dedb))

## [0.6.1](https://github.com/groundsgg/service-permissions/compare/v0.6.0...v0.6.1) (2026-07-12)


### Bug Fixes

* support Kotlin permission sync payloads ([#32](https://github.com/groundsgg/service-permissions/issues/32)) ([433acd1](https://github.com/groundsgg/service-permissions/commit/433acd177a19bb2003e9100dfd8d2d9e2ffa2037))

## [0.6.0](https://github.com/groundsgg/service-permissions/compare/v0.5.0...v0.6.0) (2026-07-12)


### Features

* support global permission snapshot sync ([#30](https://github.com/groundsgg/service-permissions/issues/30)) ([a365068](https://github.com/groundsgg/service-permissions/commit/a3650689e8c41d285392dd0a31339538b1cf74d9))

## [0.5.0](https://github.com/groundsgg/service-permissions/compare/v0.4.0...v0.5.0) (2026-07-11)


### Features

* **permissions:** expose role aggregate data ([#29](https://github.com/groundsgg/service-permissions/issues/29)) ([6c09832](https://github.com/groundsgg/service-permissions/commit/6c098323060e325188e4e67d17f2f10c6f51b015))


### Bug Fixes

* **ci:** publish the image for bare `v*` release tags ([#27](https://github.com/groundsgg/service-permissions/issues/27)) ([5b32a80](https://github.com/groundsgg/service-permissions/commit/5b32a80c0198bfc380f8c644f7a89fe0219476a5))

## [0.4.0](https://github.com/groundsgg/service-permissions/compare/v0.3.0...v0.4.0) (2026-07-11)


### Features

* add permissions policy engine ([9dacceb](https://github.com/groundsgg/service-permissions/commit/9daccebb6c691c3dd51e5da1fb494d7438d873c6))
* add permissions rest api ([#6](https://github.com/groundsgg/service-permissions/issues/6)) ([15b7c22](https://github.com/groundsgg/service-permissions/commit/15b7c228f19b91019e2bba4e37ccc014b83ff7d2))
* add permissions schema ([28dd002](https://github.com/groundsgg/service-permissions/commit/28dd002209925106e0c626d1cdeaac11b015721e))
* expose permissions grpc api ([bcc0d60](https://github.com/groundsgg/service-permissions/commit/bcc0d6012272e5cadc69365887f320a85267f953))
* generate Minecraft permission role keys ([#22](https://github.com/groundsgg/service-permissions/issues/22)) ([04972d3](https://github.com/groundsgg/service-permissions/commit/04972d3e89b56260c54e14f344345d5ac0858a44))
* **permissions:** expose role aggregate counts ([#26](https://github.com/groundsgg/service-permissions/issues/26)) ([a57189e](https://github.com/groundsgg/service-permissions/commit/a57189ed67628502df4450f4e40b89e518c848f6))
* persist permission manifests ([#20](https://github.com/groundsgg/service-permissions/issues/20)) ([e7bdb62](https://github.com/groundsgg/service-permissions/commit/e7bdb624435140daecbdadac967530381fd265da))
* prepare permissions service for platform tests ([c4acc47](https://github.com/groundsgg/service-permissions/commit/c4acc477206eefb399dced4efc60f3d21a375a24))
* prepare permissions service for platform tests ([c35a9af](https://github.com/groundsgg/service-permissions/commit/c35a9af98f14db71264fc327122a75dcb6ffd85e))
* protect permissions rest api ([#9](https://github.com/groundsgg/service-permissions/issues/9)) ([7c80a32](https://github.com/groundsgg/service-permissions/commit/7c80a329a146b743c61ea548900932ef5ec49ec5))
* scaffold permissions service ([e2d3a88](https://github.com/groundsgg/service-permissions/commit/e2d3a888b876680edba64a5f8004c41792983808))


### Bug Fixes

* avoid mutable production policy provider ([79b2acd](https://github.com/groundsgg/service-permissions/commit/79b2acdfcf69400fab8a2f8ebba5126763094404))
* cap permission snapshot expiry ([727bb5f](https://github.com/groundsgg/service-permissions/commit/727bb5fac25423b15efe2333a49b6cd437fbeab9))
* fail closed on expired permission snapshots ([e93b605](https://github.com/groundsgg/service-permissions/commit/e93b6055c7e69864802a2949a3870c65b0e10530))
* index permissions schema lookups ([43b85ee](https://github.com/groundsgg/service-permissions/commit/43b85eecfd55f3349a68035bca9ab55842f0e4de))
* **permissions:** authorize project permissions editors ([#12](https://github.com/groundsgg/service-permissions/issues/12)) ([80c63e9](https://github.com/groundsgg/service-permissions/commit/80c63e9a4bc90edf2b7c8f19fbc43d67459b519a))
* **permissions:** trust forge project role context ([#16](https://github.com/groundsgg/service-permissions/issues/16)) ([dee2326](https://github.com/groundsgg/service-permissions/commit/dee23269b0d8d5533b1e90a9be094854ca54abed))
* read project permission headers case-insensitively ([#14](https://github.com/groundsgg/service-permissions/issues/14)) ([e1bb82e](https://github.com/groundsgg/service-permissions/commit/e1bb82ed140bbeee61e1df35966fbc0283f0c749))
* reject invalid permission manifest scopes ([80409eb](https://github.com/groundsgg/service-permissions/commit/80409eb096fd51b875c8e2c290ac704e90851a9e))
* **release:** omit component name from tags ([#24](https://github.com/groundsgg/service-permissions/issues/24)) ([5c8d325](https://github.com/groundsgg/service-permissions/commit/5c8d3252ccfb0931299ea2cb0fa88cddd0e835a8))
* scope direct player permission grants ([b0a5724](https://github.com/groundsgg/service-permissions/commit/b0a5724efa3e05bd7a1be6ae8f549780ba8e3de7))
* validate permissions grpc requests ([4ff0131](https://github.com/groundsgg/service-permissions/commit/4ff01316aec7ea537ecd73d530b35f5c808fb333))

## [0.3.0](https://github.com/groundsgg/service-permissions/compare/service-permissions-v0.2.0...service-permissions-v0.3.0) (2026-07-10)


### Features

* generate Minecraft permission role keys ([#22](https://github.com/groundsgg/service-permissions/issues/22)) ([04972d3](https://github.com/groundsgg/service-permissions/commit/04972d3e89b56260c54e14f344345d5ac0858a44))

## [0.2.0](https://github.com/groundsgg/service-permissions/compare/service-permissions-v0.1.3...service-permissions-v0.2.0) (2026-07-09)


### Features

* persist permission manifests ([#20](https://github.com/groundsgg/service-permissions/issues/20)) ([e7bdb62](https://github.com/groundsgg/service-permissions/commit/e7bdb624435140daecbdadac967530381fd265da))

## [0.1.3](https://github.com/groundsgg/service-permissions/compare/service-permissions-v0.1.2...service-permissions-v0.1.3) (2026-07-07)


### Bug Fixes

* **permissions:** trust forge project role context ([#16](https://github.com/groundsgg/service-permissions/issues/16)) ([dee2326](https://github.com/groundsgg/service-permissions/commit/dee23269b0d8d5533b1e90a9be094854ca54abed))

## [0.1.2](https://github.com/groundsgg/service-permissions/compare/service-permissions-v0.1.1...service-permissions-v0.1.2) (2026-07-07)


### Bug Fixes

* read project permission headers case-insensitively ([#14](https://github.com/groundsgg/service-permissions/issues/14)) ([e1bb82e](https://github.com/groundsgg/service-permissions/commit/e1bb82ed140bbeee61e1df35966fbc0283f0c749))

## [0.1.1](https://github.com/groundsgg/service-permissions/compare/service-permissions-v0.1.0...service-permissions-v0.1.1) (2026-07-06)


### Bug Fixes

* **permissions:** authorize project permissions editors ([#12](https://github.com/groundsgg/service-permissions/issues/12)) ([80c63e9](https://github.com/groundsgg/service-permissions/commit/80c63e9a4bc90edf2b7c8f19fbc43d67459b519a))

## [0.1.0](https://github.com/groundsgg/service-permissions/compare/service-permissions-v0.0.1...service-permissions-v0.1.0) (2026-06-30)


### Features

* add permissions policy engine ([9dacceb](https://github.com/groundsgg/service-permissions/commit/9daccebb6c691c3dd51e5da1fb494d7438d873c6))
* add permissions rest api ([#6](https://github.com/groundsgg/service-permissions/issues/6)) ([15b7c22](https://github.com/groundsgg/service-permissions/commit/15b7c228f19b91019e2bba4e37ccc014b83ff7d2))
* add permissions schema ([28dd002](https://github.com/groundsgg/service-permissions/commit/28dd002209925106e0c626d1cdeaac11b015721e))
* expose permissions grpc api ([bcc0d60](https://github.com/groundsgg/service-permissions/commit/bcc0d6012272e5cadc69365887f320a85267f953))
* prepare permissions service for platform tests ([c4acc47](https://github.com/groundsgg/service-permissions/commit/c4acc477206eefb399dced4efc60f3d21a375a24))
* prepare permissions service for platform tests ([c35a9af](https://github.com/groundsgg/service-permissions/commit/c35a9af98f14db71264fc327122a75dcb6ffd85e))
* protect permissions rest api ([#9](https://github.com/groundsgg/service-permissions/issues/9)) ([7c80a32](https://github.com/groundsgg/service-permissions/commit/7c80a329a146b743c61ea548900932ef5ec49ec5))
* scaffold permissions service ([e2d3a88](https://github.com/groundsgg/service-permissions/commit/e2d3a888b876680edba64a5f8004c41792983808))


### Bug Fixes

* avoid mutable production policy provider ([79b2acd](https://github.com/groundsgg/service-permissions/commit/79b2acdfcf69400fab8a2f8ebba5126763094404))
* cap permission snapshot expiry ([727bb5f](https://github.com/groundsgg/service-permissions/commit/727bb5fac25423b15efe2333a49b6cd437fbeab9))
* fail closed on expired permission snapshots ([e93b605](https://github.com/groundsgg/service-permissions/commit/e93b6055c7e69864802a2949a3870c65b0e10530))
* index permissions schema lookups ([43b85ee](https://github.com/groundsgg/service-permissions/commit/43b85eecfd55f3349a68035bca9ab55842f0e4de))
* reject invalid permission manifest scopes ([80409eb](https://github.com/groundsgg/service-permissions/commit/80409eb096fd51b875c8e2c290ac704e90851a9e))
* scope direct player permission grants ([b0a5724](https://github.com/groundsgg/service-permissions/commit/b0a5724efa3e05bd7a1be6ae8f549780ba8e3de7))
* validate permissions grpc requests ([4ff0131](https://github.com/groundsgg/service-permissions/commit/4ff01316aec7ea537ecd73d530b35f5c808fb333))
