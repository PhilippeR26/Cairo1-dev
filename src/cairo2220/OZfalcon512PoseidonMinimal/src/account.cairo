// SPDX-License-Identifier: MIT
// See THIRD_PARTY_NOTICES.md.

/// OpenZeppelin's upgradeable Falcon-512 account with SRC9 and S2morrow's 61-felt signatures:
/// `pack(s1) (29) | 2 | salt_0 | salt_1 | pack(s1 * h) (29)`, Poseidon hash-to-point.
///
/// WARNING: OZ's Falcon presets share the key layout but expect another signature format. Other
/// presets need a storage migration.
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

    #[abi(embed_v0)]
    pub(crate) impl Falcon512AccountMixinImpl =
        Falcon512AccountComponent::Falcon512AccountMixinImpl<
            ContractState, Falcon512PoseidonVerifier,
        >;
    impl Falcon512AccountInternalImpl = Falcon512AccountComponent::InternalImpl<ContractState>;

    #[abi(embed_v0)]
    impl OutsideExecutionV2Impl =
        SRC9Component::OutsideExecutionV2Impl<ContractState>;
    impl OutsideExecutionInternalImpl = SRC9Component::InternalImpl<ContractState>;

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

    /// `public_key`: 29 canonical packed felts of the NTT-domain key, not all zero.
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
