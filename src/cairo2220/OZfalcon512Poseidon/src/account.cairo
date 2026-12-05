// SPDX-License-Identifier: MIT
//
// NOT AUDITED. This account combines an OpenZeppelin release candidate with a verifier written
// for this package (src/verifier.cairo), and nobody has audited the result. Do not use it to
// hold real funds.
//
// Copied from OpenZeppelin Contracts for Cairo, tag v4.1.0-rc.0 (commit
// 37b0ce066755a68ee7af44bccb746d02cb0da8a9), packages/presets/src/falcon_512_shake_account.cairo,
// MIT licence. Changes: the module name, the doc comment, and the verifier
// (`Falcon512PoseidonVerifier` instead of `Falcon512ShakeVerifier`).

/// # Falcon512PoseidonAccountUpgradeable
///
/// OpenZeppelin's upgradeable Falcon-512 account, with the signature format of the S2morrow
/// account: a Poseidon hash-to-point, and 61-felt signatures
/// `pack(s1) (29) | 2 | salt_0 | salt_1 | pack(s1 * h) (29)`, where 2 is the salt length.
/// It supports outside execution by implementing SRC9. Its public-key and signature formats are
/// contract-specific encodings for the FALCON submission verification relation, rather than
/// FN-DSA (FIPS 206) encodings.
///
/// WARNING: Upgrades must preserve the Falcon key layout and encoding. OpenZeppelin's Falcon
/// presets share this layout, but they expect another signature format. Standard and Eth account
/// presets require an explicit storage migration. Class replacement alone can leave the account
/// unable to validate transactions.
#[starknet::contract(account)]
pub mod Falcon512PoseidonAccountUpgradeable {
    use openzeppelin_account::Falcon512AccountComponent;
    use openzeppelin_account::extensions::SRC9Component;
    use openzeppelin_interfaces::upgrades::IUpgradeable;
    use openzeppelin_introspection::src5::SRC5Component;
    use openzeppelin_upgrades::UpgradeableComponent;
    use starknet::ClassHash;
    use crate::verifier::Falcon512PoseidonVerifier;

    component!(path: Falcon512AccountComponent, storage: account, event: AccountEvent);
    component!(path: SRC5Component, storage: src5, event: SRC5Event);
    component!(path: SRC9Component, storage: src9, event: SRC9Event);
    component!(path: UpgradeableComponent, storage: upgradeable, event: UpgradeableEvent);

    // Falcon512Account Mixin
    #[abi(embed_v0)]
    pub(crate) impl Falcon512AccountMixinImpl =
        Falcon512AccountComponent::Falcon512AccountMixinImpl<
            ContractState, Falcon512PoseidonVerifier,
        >;
    impl Falcon512AccountInternalImpl = Falcon512AccountComponent::InternalImpl<ContractState>;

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
        pub account: Falcon512AccountComponent::Storage,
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
        AccountEvent: Falcon512AccountComponent::Event,
        #[flat]
        SRC5Event: SRC5Component::Event,
        #[flat]
        SRC9Event: SRC9Component::Event,
        #[flat]
        UpgradeableEvent: UpgradeableComponent::Event,
    }

    /// Initializes the account with a nonzero, canonical 29-felt NTT-domain Falcon-512 public key.
    /// Transform coefficient-domain keys before packing and verify key usability before deployment.
    #[constructor]
    pub fn constructor(ref self: ContractState, public_key: Array<felt252>) {
        self.account.initializer::<Falcon512PoseidonVerifier>(public_key);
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
