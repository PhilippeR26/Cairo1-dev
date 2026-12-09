// SPDX-License-Identifier: MIT
// See THIRD_PARTY_NOTICES.md.

/// OpenZeppelin's upgradeable account with SLH-BLAKE2s-128s signatures and SRC9.
///
/// WARNING: an upgrade must keep the 2-felt key in `SlhDsaAccount_public_key`, else the account
/// can no longer validate transactions.
#[starknet::contract(account)]
pub mod SlhBlake2s128sAccountUpgradeable {
    use openzeppelin_account::extensions::SRC9Component;
    use openzeppelin_interfaces::upgrades::IUpgradeable;
    use openzeppelin_introspection::src5::SRC5Component;
    use openzeppelin_upgrades::UpgradeableComponent;
    use starknet::ClassHash;
    use crate::account_component::SlhDsaAccountComponent;
    use crate::verifier::SlhBlake2s128sVerifier;

    component!(path: SlhDsaAccountComponent, storage: account, event: AccountEvent);
    component!(path: SRC5Component, storage: src5, event: SRC5Event);
    component!(path: SRC9Component, storage: src9, event: SRC9Event);
    component!(path: UpgradeableComponent, storage: upgradeable, event: UpgradeableEvent);

    #[abi(embed_v0)]
    pub(crate) impl SlhDsaAccountMixinImpl =
        SlhDsaAccountComponent::SlhDsaAccountMixinImpl<ContractState, SlhBlake2s128sVerifier>;
    impl SlhDsaAccountInternalImpl = SlhDsaAccountComponent::InternalImpl<ContractState>;

    #[abi(embed_v0)]
    impl OutsideExecutionV2Impl =
        SRC9Component::OutsideExecutionV2Impl<ContractState>;
    impl OutsideExecutionInternalImpl = SRC9Component::InternalImpl<ContractState>;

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

    /// `public_key`: `PK.seed`, `PK.root`, each below 2^128, not both zero.
    #[constructor]
    pub fn constructor(ref self: ContractState, public_key: Array<felt252>) {
        self.account.initializer::<SlhBlake2s128sVerifier>(public_key);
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
