// SPDX-License-Identifier: MIT
// See THIRD_PARTY_NOTICES.md.

use crate::signature_verifier::SlhDsaSignatureVerifier;

/// Account with a 2-felt SLH-DSA public key (`PK.seed`, `PK.root`).
#[starknet::component]
pub mod SlhDsaAccountComponent {
    use core::hash::{HashStateExTrait, HashStateTrait};
    use core::num::traits::Zero;
    use core::poseidon::{PoseidonTrait, poseidon_hash_span};
    use openzeppelin_account::utils::is_tx_version_valid;
    use openzeppelin_interfaces::accounts as interface;
    use openzeppelin_introspection::src5::SRC5Component;
    use openzeppelin_introspection::src5::SRC5Component::{
        InternalTrait as SRC5InternalTrait, SRC5Impl,
    };
    use openzeppelin_utils::execution::execute_single_call;
    use starknet::account::Call;
    use starknet::storage::{
        MutableVecTrait, StoragePointerReadAccess, StoragePointerWriteAccess, Vec, VecTrait,
    };
    use super::SlhDsaSignatureVerifier;

    #[storage]
    pub struct Storage {
        pub SlhDsaAccount_public_key: Vec<felt252>,
    }

    #[event]
    #[derive(Drop, Debug, PartialEq, starknet::Event)]
    pub enum Event {
        OwnerAdded: OwnerAdded,
        OwnerRemoved: OwnerRemoved,
    }

    #[derive(Drop, Debug, PartialEq, starknet::Event)]
    pub struct OwnerAdded {
        #[key]
        pub new_owner_guid: felt252,
    }

    #[derive(Drop, Debug, PartialEq, starknet::Event)]
    pub struct OwnerRemoved {
        #[key]
        pub removed_owner_guid: felt252,
    }

    pub mod Errors {
        pub const INVALID_CALLER: felt252 = 'SLH-DSA: invalid caller';
        pub const INVALID_PUBLIC_KEY: felt252 = 'SLH-DSA: invalid public key';
        pub const INVALID_SIGNATURE: felt252 = 'SLH-DSA: invalid signature';
        pub const INVALID_TX_VERSION: felt252 = 'SLH-DSA: invalid tx version';
        pub const UNAUTHORIZED: felt252 = 'SLH-DSA: unauthorized';
    }

    #[embeddable_as(SRC6Impl)]
    impl SRC6<
        TContractState,
        impl Verifier: SlhDsaSignatureVerifier,
        +HasComponent<TContractState>,
        +SRC5Component::HasComponent<TContractState>,
        +Drop<TContractState>,
    > of interface::ISRC6<ComponentState<TContractState>> {
        fn __execute__(self: @ComponentState<TContractState>, calls: Array<Call>) {
            // Only the protocol (caller 0) may call.
            let sender = starknet::get_caller_address();
            assert(sender.is_zero(), Errors::INVALID_CALLER);
            assert(is_tx_version_valid(), Errors::INVALID_TX_VERSION);

            for call in calls.span() {
                execute_single_call(call);
            }
        }

        fn __validate__(self: @ComponentState<TContractState>, calls: Array<Call>) -> felt252 {
            self.validate_transaction::<Verifier>()
        }

        fn is_valid_signature(
            self: @ComponentState<TContractState>, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            if Verifier::verify(hash, self.read_public_key().span(), signature.span()) {
                starknet::VALIDATED
            } else {
                0
            }
        }
    }

    #[embeddable_as(DeclarerImpl)]
    impl Declarer<
        TContractState,
        impl Verifier: SlhDsaSignatureVerifier,
        +HasComponent<TContractState>,
        +SRC5Component::HasComponent<TContractState>,
        +Drop<TContractState>,
    > of interface::IDeclarer<ComponentState<TContractState>> {
        fn __validate_declare__(
            self: @ComponentState<TContractState>, class_hash: felt252,
        ) -> felt252 {
            self.validate_transaction::<Verifier>()
        }
    }

    #[embeddable_as(DeployableImpl)]
    impl Deployable<
        TContractState,
        impl Verifier: SlhDsaSignatureVerifier,
        +HasComponent<TContractState>,
        +SRC5Component::HasComponent<TContractState>,
        +Drop<TContractState>,
    > of interface::IFeltArrayDeployable<ComponentState<TContractState>> {
        fn __validate_deploy__(
            self: @ComponentState<TContractState>,
            class_hash: felt252,
            contract_address_salt: felt252,
            public_key: Array<felt252>,
        ) -> felt252 {
            self.validate_transaction::<Verifier>()
        }
    }

    #[embeddable_as(PublicKeyImpl)]
    impl PublicKey<
        TContractState,
        impl Verifier: SlhDsaSignatureVerifier,
        +HasComponent<TContractState>,
        +SRC5Component::HasComponent<TContractState>,
        +Drop<TContractState>,
    > of interface::IFeltArrayPublicKey<ComponentState<TContractState>> {
        fn get_public_key(self: @ComponentState<TContractState>) -> Array<felt252> {
            self.read_public_key()
        }

        /// Self-call only; `signature` is the new key's acceptance (`assert_valid_new_owner`).
        fn set_public_key(
            ref self: ComponentState<TContractState>,
            new_public_key: Array<felt252>,
            signature: Span<felt252>,
        ) {
            self.assert_only_self();
            assert(
                Verifier::is_valid_public_key(new_public_key.span()), Errors::INVALID_PUBLIC_KEY,
            );

            let current_public_key = self.read_public_key();
            let removed_owner_guid = poseidon_hash_span(current_public_key.span());
            let current_owner = current_public_key.span();
            let new_owner = new_public_key.span();
            self.assert_valid_new_owner::<Verifier>(current_owner, new_owner, signature);

            self.emit(OwnerRemoved { removed_owner_guid });
            self._set_public_key(new_public_key);
        }
    }

    #[embeddable_as(SRC6CamelOnlyImpl)]
    impl SRC6CamelOnly<
        TContractState,
        impl Verifier: SlhDsaSignatureVerifier,
        +HasComponent<TContractState>,
        +SRC5Component::HasComponent<TContractState>,
        +Drop<TContractState>,
    > of interface::ISRC6CamelOnly<ComponentState<TContractState>> {
        fn isValidSignature(
            self: @ComponentState<TContractState>, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            SRC6::is_valid_signature(self, hash, signature)
        }
    }

    #[embeddable_as(PublicKeyCamelImpl)]
    impl PublicKeyCamel<
        TContractState,
        impl Verifier: SlhDsaSignatureVerifier,
        +HasComponent<TContractState>,
        +SRC5Component::HasComponent<TContractState>,
        +Drop<TContractState>,
    > of interface::IFeltArrayPublicKeyCamel<ComponentState<TContractState>> {
        fn getPublicKey(self: @ComponentState<TContractState>) -> Array<felt252> {
            self.read_public_key()
        }

        fn setPublicKey(
            ref self: ComponentState<TContractState>,
            newPublicKey: Array<felt252>,
            signature: Span<felt252>,
        ) {
            PublicKey::set_public_key(ref self, newPublicKey, signature);
        }
    }

    #[embeddable_as(SlhDsaAccountMixinImpl)]
    impl SlhDsaAccountMixin<
        TContractState,
        impl Verifier: SlhDsaSignatureVerifier,
        +HasComponent<TContractState>,
        impl SRC5: SRC5Component::HasComponent<TContractState>,
        +Drop<TContractState>,
    > of interface::FeltArrayAccountABI<ComponentState<TContractState>> {
        fn __execute__(self: @ComponentState<TContractState>, calls: Array<Call>) {
            SRC6::__execute__(self, calls)
        }

        fn __validate__(self: @ComponentState<TContractState>, calls: Array<Call>) -> felt252 {
            SRC6::__validate__(self, calls)
        }

        fn is_valid_signature(
            self: @ComponentState<TContractState>, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            SRC6::is_valid_signature(self, hash, signature)
        }

        fn isValidSignature(
            self: @ComponentState<TContractState>, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            SRC6CamelOnly::isValidSignature(self, hash, signature)
        }

        fn __validate_declare__(
            self: @ComponentState<TContractState>, class_hash: felt252,
        ) -> felt252 {
            Declarer::__validate_declare__(self, class_hash)
        }

        fn __validate_deploy__(
            self: @ComponentState<TContractState>,
            class_hash: felt252,
            contract_address_salt: felt252,
            public_key: Array<felt252>,
        ) -> felt252 {
            Deployable::__validate_deploy__(self, class_hash, contract_address_salt, public_key)
        }

        fn get_public_key(self: @ComponentState<TContractState>) -> Array<felt252> {
            PublicKey::get_public_key(self)
        }

        fn set_public_key(
            ref self: ComponentState<TContractState>,
            new_public_key: Array<felt252>,
            signature: Span<felt252>,
        ) {
            PublicKey::set_public_key(ref self, new_public_key, signature);
        }

        fn getPublicKey(self: @ComponentState<TContractState>) -> Array<felt252> {
            PublicKeyCamel::getPublicKey(self)
        }

        fn setPublicKey(
            ref self: ComponentState<TContractState>,
            newPublicKey: Array<felt252>,
            signature: Span<felt252>,
        ) {
            PublicKeyCamel::setPublicKey(ref self, newPublicKey, signature);
        }

        fn supports_interface(
            self: @ComponentState<TContractState>, interface_id: felt252,
        ) -> bool {
            let src5 = get_dep_component!(self, SRC5);
            src5.supports_interface(interface_id)
        }
    }

    #[generate_trait]
    pub impl InternalImpl<
        TContractState,
        +HasComponent<TContractState>,
        impl SRC5: SRC5Component::HasComponent<TContractState>,
        +Drop<TContractState>,
    > of InternalTrait<TContractState> {
        /// No reinitialization guard: call it from the constructor only.
        fn initializer<impl Verifier: SlhDsaSignatureVerifier>(
            ref self: ComponentState<TContractState>, public_key: Array<felt252>,
        ) {
            assert(Verifier::is_valid_public_key(public_key.span()), Errors::INVALID_PUBLIC_KEY);

            let mut src5_component = get_dep_component_mut!(ref self, SRC5);
            src5_component.register_interface(interface::ISRC6_ID);

            self._set_public_key(public_key);
        }

        fn assert_only_self(self: @ComponentState<TContractState>) {
            let caller = starknet::get_caller_address();
            let self = starknet::get_contract_address();
            assert(self == caller, Errors::UNAUTHORIZED);
        }

        /// WARNING: assumes that `current_owner` is the current owner; does not check it.
        fn assert_valid_new_owner<impl Verifier: SlhDsaSignatureVerifier>(
            self: @ComponentState<TContractState>,
            current_owner: Span<felt252>,
            new_owner: Span<felt252>,
            signature: Span<felt252>,
        ) {
            let message_hash = PoseidonTrait::new()
                .update_with('StarkNet Message')
                .update_with('accept_ownership')
                .update_with(starknet::get_contract_address())
                .update_with(poseidon_hash_span(current_owner))
                .finalize();

            assert(Verifier::verify(message_hash, new_owner, signature), Errors::INVALID_SIGNATURE);
        }

        fn validate_transaction<impl Verifier: SlhDsaSignatureVerifier>(
            self: @ComponentState<TContractState>,
        ) -> felt252 {
            let tx_info = starknet::get_tx_info().unbox();
            assert(
                Verifier::verify(
                    tx_info.transaction_hash, self.read_public_key().span(), tx_info.signature,
                ),
                Errors::INVALID_SIGNATURE,
            );
            starknet::VALIDATED
        }

        /// The key length is fixed once set. Callers do the encoding and authorization checks.
        fn _set_public_key(
            ref self: ComponentState<TContractState>, new_public_key: Array<felt252>,
        ) {
            let new_owner_guid = poseidon_hash_span(new_public_key.span());
            let stored_len = self.SlhDsaAccount_public_key.len();

            if stored_len == 0 {
                for felt in new_public_key {
                    self.SlhDsaAccount_public_key.push(felt);
                }
            } else {
                assert(stored_len == new_public_key.len().into(), Errors::INVALID_PUBLIC_KEY);
                let mut index = 0;
                for felt in new_public_key {
                    self.SlhDsaAccount_public_key.at(index).write(felt);
                    index += 1;
                }
            }

            self.emit(OwnerAdded { new_owner_guid });
        }

        fn read_public_key(self: @ComponentState<TContractState>) -> Array<felt252> {
            let mut public_key = array![];
            let len = self.SlhDsaAccount_public_key.len();
            let mut index = 0;
            while index != len {
                public_key.append(self.SlhDsaAccount_public_key.at(index).read());
                index += 1;
            }
            public_key
        }
    }
}
