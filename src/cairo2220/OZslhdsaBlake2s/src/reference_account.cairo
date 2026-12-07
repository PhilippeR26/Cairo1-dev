// SPDX-License-Identifier: MIT
// OpenZeppelin Contracts for Cairo v4.0.1
// (presets/src/falcon_512_shake_account.cairo)
// Copyright (c) 2021-2026 Zeppelin Group Ltd
// Origin: https://github.com/OpenZeppelin/cairo-contracts, tag v4.1.0-rc.0, commit
// 37b0ce066755a68ee7af44bccb746d02cb0da8a9, file
// packages/presets/src/falcon_512_shake_account.cairo.
// See THIRD_PARTY_NOTICES.md.
// NOT AUDITED.
// Changes: the module name; the component (`SlhDsaAccountComponent`) and its impl names; the
// verifier (`SlhDsaBlake2sReferenceVerifier`, Bramble's verifier unchanged); the doc comments.

/// # SlhDsaBlake2sReferenceAccount Preset
///
/// The account of this package with Bramble's verifier, unchanged, instead of the optimized one.
/// It serves as a reference: the tests compare its gas and its verdicts with those of
/// `SlhDsaBlake2sAccountUpgradeable`. Same key and signature formats: a 2-felt public key and
/// 491-felt SLH-DSA-BLAKE2s-128s signatures (not standard). Supports outside execution by
/// implementing SRC9.
///
/// WARNING: Upgrades must preserve the SLH-DSA key layout: 2 felts in `SlhDsaAccount_public_key`.
/// `SlhDsaBlake2sAccountUpgradeable` shares this layout; Stark and Eth account presets require an
/// explicit storage migration. Class replacement alone can leave the account unable to validate
/// transactions.
#[starknet::contract(account)]
pub mod SlhDsaBlake2sReferenceAccountUpgradeable {
    use openzeppelin_account::extensions::SRC9Component;
    use openzeppelin_interfaces::upgrades::IUpgradeable;
    use openzeppelin_introspection::src5::SRC5Component;
    use openzeppelin_upgrades::UpgradeableComponent;
    use starknet::ClassHash;
    use crate::account_component::SlhDsaAccountComponent;
    use crate::reference::SlhDsaBlake2sReferenceVerifier;

    component!(path: SlhDsaAccountComponent, storage: account, event: AccountEvent);
    component!(path: SRC5Component, storage: src5, event: SRC5Event);
    component!(path: SRC9Component, storage: src9, event: SRC9Event);
    component!(path: UpgradeableComponent, storage: upgradeable, event: UpgradeableEvent);

    // SlhDsaAccount Mixin
    #[abi(embed_v0)]
    pub(crate) impl SlhDsaAccountMixinImpl =
        SlhDsaAccountComponent::SlhDsaAccountMixinImpl<
            ContractState, SlhDsaBlake2sReferenceVerifier,
        >;
    impl SlhDsaAccountInternalImpl = SlhDsaAccountComponent::InternalImpl<ContractState>;

    // SRC9
    #[abi(embed_v0)]
    impl OutsideExecutionV2Impl =
        SRC9Component::OutsideExecutionV2Impl<ContractState>;
    impl OutsideExecutionInternalImpl = SRC9Component::InternalImpl<ContractState>;

    // Upgradeable
    impl UpgradeableInternalImpl = UpgradeableComponent::InternalImpl<ContractState>;

    #[storage]
    pub struct Storage {
        #[substorage(v0)]
        pub account: SlhDsaAccountComponent::Storage,
        #[substorage(v0)]
        pub src5: SRC5Component::Storage,
        #[substorage(v0)]
        pub src9: SRC9Component::Storage,
        #[substorage(v0)]
        pub upgradeable: UpgradeableComponent::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        #[flat]
        AccountEvent: SlhDsaAccountComponent::Event,
        #[flat]
        SRC5Event: SRC5Component::Event,
        #[flat]
        SRC9Event: SRC9Component::Event,
        #[flat]
        UpgradeableEvent: UpgradeableComponent::Event,
    }

    /// Initializes the account with an SLH-DSA public key: 2 felts, `PK.seed` and `PK.root`, each
    /// below 2^128, not both zero.
    #[constructor]
    pub fn constructor(ref self: ContractState, public_key: Array<felt252>) {
        self.account.initializer::<SlhDsaBlake2sReferenceVerifier>(public_key);
        self.src9.initializer();
    }

    #[abi(embed_v0)]
    impl UpgradeableImpl of IUpgradeable<ContractState> {
        fn upgrade(ref self: ContractState, new_class_hash: ClassHash) {
            self.account.assert_only_self();
            self.upgradeable.upgrade(new_class_hash);
        }
    }
}
