// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Assertion} from "credible-std/Assertion.sol";
import {PhEvm} from "credible-std/PhEvm.sol";

import {IPrivacyPool, IPrivacyPoolSimple} from "interfaces/IPrivacyPool.sol";
import {ProofLib} from "contracts/lib/ProofLib.sol";

/// @title PrivacyPoolAssertion
/// @notice Assertions for the Privacy Pool ETH implementation
/// @dev Covers critical invariants:
///      - 2: No double spending (nullifier can only be spent once)
///      - 6: Ragequit shouldn't modify the pool root
///      - ACC-1: Pool balance consistency
contract PrivacyPoolAssertion is Assertion {
    using ProofLib for ProofLib.WithdrawProof;
    using ProofLib for ProofLib.RagequitProof;

    /// @notice Register triggers for all assertion functions
    function triggers() external view override {
        // Invariant 2 & ACC-1: No double spend + balance check on withdraw
        registerCallTrigger(this.assertionWithdrawIntegrity.selector, IPrivacyPool.withdraw.selector);

        // Invariant 2, 6 & ACC-1: No double spend + no root change + balance check on ragequit
        registerCallTrigger(this.assertionRagequitIntegrity.selector, IPrivacyPool.ragequit.selector);

        // Invariant ACC-1: Balance increases correctly on deposit
        registerCallTrigger(this.assertionDepositIntegrity.selector, IPrivacyPool.deposit.selector);
    }

    /// @notice Invariant 2 + ACC-1: Validates withdraw doesn't double-spend and balance decreases correctly
    /// @dev Triggered on withdraw() calls
    function assertionWithdrawIntegrity() external {
        IPrivacyPoolSimple pool = IPrivacyPoolSimple(ph.getAssertionAdopter());

        // Get all withdraw calls in this transaction
        PhEvm.CallInputs[] memory calls = ph.getCallInputs(
            address(pool),
            IPrivacyPool.withdraw.selector
        );

        for (uint256 i = 0; i < calls.length; i++) {
            // Decode the withdraw proof to get the nullifier and withdrawn value
            (
                ,
                ProofLib.WithdrawProof memory proof
            ) = abi.decode(calls[i].input, (IPrivacyPool.Withdrawal, ProofLib.WithdrawProof));

            uint256 nullifierHash = proof.existingNullifierHash();
            uint256 withdrawnValue = proof.withdrawnValue();

            // Check pre-state: nullifier should NOT be spent before this call
            ph.forkPreCall(calls[i].id);
            bool wasSpentBefore = pool.nullifierHashes(nullifierHash);
            uint256 balanceBefore = address(pool).balance;

            // Check post-state: nullifier MUST be spent after this call
            ph.forkPostCall(calls[i].id);
            bool isSpentAfter = pool.nullifierHashes(nullifierHash);
            uint256 balanceAfter = address(pool).balance;

            // Invariant 2: No double spending
            // If the call succeeded, nullifier must transition from false -> true
            require(!wasSpentBefore, "INV-2: Nullifier was already spent before withdraw");
            require(isSpentAfter, "INV-2: Nullifier not marked as spent after withdraw");

            // Invariant ACC-1: Balance must decrease by exactly the withdrawn value
            require(
                balanceBefore - balanceAfter == withdrawnValue,
                "ACC-1: Balance change doesn't match withdrawn value"
            );
        }
    }

    /// @notice Invariant 2, 6, ACC-1: Validates ragequit doesn't double-spend, doesn't change root, and balance decreases correctly
    /// @dev Triggered on ragequit() calls
    function assertionRagequitIntegrity() external {
        IPrivacyPoolSimple pool = IPrivacyPoolSimple(ph.getAssertionAdopter());

        // Get all ragequit calls in this transaction
        PhEvm.CallInputs[] memory calls = ph.getCallInputs(
            address(pool),
            IPrivacyPool.ragequit.selector
        );

        for (uint256 i = 0; i < calls.length; i++) {
            // Decode the ragequit proof to get the nullifier and value
            ProofLib.RagequitProof memory proof = abi.decode(
                calls[i].input,
                (ProofLib.RagequitProof)
            );

            uint256 nullifierHash = proof.nullifierHash();
            uint256 ragequitValue = proof.value();

            // Check pre-state
            ph.forkPreCall(calls[i].id);
            bool wasSpentBefore = pool.nullifierHashes(nullifierHash);
            uint256 rootBefore = pool.currentRoot();
            uint256 balanceBefore = address(pool).balance;

            // Check post-state
            ph.forkPostCall(calls[i].id);
            bool isSpentAfter = pool.nullifierHashes(nullifierHash);
            uint256 rootAfter = pool.currentRoot();
            uint256 balanceAfter = address(pool).balance;

            // Invariant 2: No double spending
            require(!wasSpentBefore, "INV-2: Nullifier was already spent before ragequit");
            require(isSpentAfter, "INV-2: Nullifier not marked as spent after ragequit");

            // Invariant 6: Ragequit should NOT modify the pool root
            require(rootBefore == rootAfter, "INV-6: Ragequit modified the pool root");

            // Invariant ACC-1: Balance must decrease by exactly the ragequit value
            require(
                balanceBefore - balanceAfter == ragequitValue,
                "ACC-1: Balance change doesn't match ragequit value"
            );
        }
    }

    /// @notice Invariant ACC-1: Validates deposit increases balance correctly
    /// @dev Triggered on deposit() calls
    function assertionDepositIntegrity() external {
        IPrivacyPoolSimple pool = IPrivacyPoolSimple(ph.getAssertionAdopter());

        // Get all deposit calls in this transaction
        PhEvm.CallInputs[] memory calls = ph.getCallInputs(
            address(pool),
            IPrivacyPool.deposit.selector
        );

        for (uint256 i = 0; i < calls.length; i++) {
            // Decode deposit args: (address _depositor, uint256 _value, uint256 _precommitment)
            (, uint256 depositValue,) = abi.decode(
                calls[i].input,
                (address, uint256, uint256)
            );

            // Check pre-state
            ph.forkPreCall(calls[i].id);
            uint256 balanceBefore = address(pool).balance;

            // Check post-state
            ph.forkPostCall(calls[i].id);
            uint256 balanceAfter = address(pool).balance;

            // Invariant ACC-1: Balance must increase by exactly the deposit value
            require(
                balanceAfter - balanceBefore == depositValue,
                "ACC-1: Balance change doesn't match deposit value"
            );
        }
    }
}
