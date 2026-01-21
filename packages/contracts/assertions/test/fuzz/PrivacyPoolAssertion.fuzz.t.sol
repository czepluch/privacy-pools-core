// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {CredibleTest} from "credible-std/CredibleTest.sol";

import {Entrypoint, IEntrypoint} from "contracts/Entrypoint.sol";
import {IPrivacyPool} from "contracts/PrivacyPool.sol";
import {PrivacyPoolSimple} from "contracts/implementations/PrivacyPoolSimple.sol";
import {ProofLib} from "contracts/lib/ProofLib.sol";

import {IERC20} from "@oz/interfaces/IERC20.sol";
import {ERC1967Proxy} from "@oz/proxy/ERC1967/ERC1967Proxy.sol";

import {PrivacyPoolAssertion} from "../../src/PrivacyPoolAssertion.a.sol";

/// @title MockVerifier
/// @notice Simple mock verifier for testing that always returns true
contract MockVerifier {
    function verifyProof(
        uint256[2] calldata,
        uint256[2][2] calldata,
        uint256[2] calldata,
        uint256[4] calldata
    ) external pure returns (bool) {
        return true;
    }

    function verifyProof(
        uint256[2] calldata,
        uint256[2][2] calldata,
        uint256[2] calldata,
        uint256[8] calldata
    ) external pure returns (bool) {
        return true;
    }
}

/// @title PrivacyPoolAssertionFuzzTest
/// @notice Fuzz tests for PrivacyPoolAssertion
/// @dev Tests assertions with various deposit/withdrawal amounts and sequences
contract PrivacyPoolAssertionFuzzTest is Test, CredibleTest {
    using ProofLib for ProofLib.WithdrawProof;
    using ProofLib for ProofLib.RagequitProof;

    // Constants
    address constant NATIVE_ASSET = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;
    uint256 constant SNARK_SCALAR_FIELD =
        21_888_242_871_839_275_222_246_405_745_257_275_088_548_364_400_416_034_343_698_204_186_575_808_495_617;

    // Test contracts
    MockVerifier public mockVerifier;
    Entrypoint public entrypoint;
    PrivacyPoolSimple public pool;
    PrivacyPoolAssertion public assertion;

    // Test accounts
    address public owner = makeAddr("owner");
    address public postman = makeAddr("postman");
    address public depositor = makeAddr("depositor");
    address public relayer = makeAddr("relayer");

    // Test parameters
    uint256 constant MIN_DEPOSIT = 1 ether;
    uint256 constant MAX_DEPOSIT = 1000 ether;
    uint256 constant VETTING_FEE_BPS = 100; // 1%
    uint256 constant MAX_RELAY_FEE_BPS = 150; // 1.5%

    // Tracking for fuzz tests
    uint256 internal nullifierCounter;

    function setUp() public {
        // Deploy mock verifier
        mockVerifier = new MockVerifier();

        // Deploy and initialize entrypoint using ERC1967Proxy
        Entrypoint impl = new Entrypoint();
        ERC1967Proxy proxy = new ERC1967Proxy(
            address(impl),
            abi.encodeCall(Entrypoint.initialize, (owner, postman))
        );
        entrypoint = Entrypoint(payable(address(proxy)));

        // Deploy ETH pool
        pool = new PrivacyPoolSimple(
            address(entrypoint),
            address(mockVerifier),
            address(mockVerifier)
        );

        // Register pool
        vm.prank(owner);
        entrypoint.registerPool(
            IERC20(NATIVE_ASSET),
            IPrivacyPool(address(pool)),
            MIN_DEPOSIT,
            VETTING_FEE_BPS,
            MAX_RELAY_FEE_BPS
        );

        // Update ASP root (required for withdrawals)
        vm.prank(postman);
        entrypoint.updateRoot(1, "ipfs_cid_ipfs_cid_ipfs_cid_ipfs_cid");

        // Deploy assertion contract
        assertion = new PrivacyPoolAssertion();

        // Fund test accounts
        vm.deal(depositor, 10000 ether);
        vm.deal(relayer, 100 ether);
    }

    /*///////////////////////////////////////////////////////////////
                    FUZZ: DEPOSIT ASSERTION TESTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Fuzz test: deposit assertion with various amounts (ACC-1)
    function testFuzz_AssertionDepositIntegrity(uint256 depositAmount) public {
        // Bound deposit amount to valid range
        depositAmount = bound(depositAmount, MIN_DEPOSIT, MAX_DEPOSIT);
        uint256 precommitment = uint256(keccak256(abi.encode("precommit", depositAmount)));

        cl.assertion(
            address(pool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionDepositIntegrity.selector
        );

        vm.prank(depositor);
        entrypoint.deposit{value: depositAmount}(precommitment);
    }

    /// @notice Fuzz test: multiple deposits with different amounts
    function testFuzz_AssertionMultipleDeposits(uint256[3] memory amounts) public {
        for (uint256 i = 0; i < 3; i++) {
            amounts[i] = bound(amounts[i], MIN_DEPOSIT, MAX_DEPOSIT / 3);
            uint256 precommitment = uint256(keccak256(abi.encode("precommit", i, amounts[i])));

            cl.assertion(
                address(pool),
                type(PrivacyPoolAssertion).creationCode,
                assertion.assertionDepositIntegrity.selector
            );

            vm.prank(depositor);
            entrypoint.deposit{value: amounts[i]}(precommitment);
        }
    }

    /*///////////////////////////////////////////////////////////////
                    FUZZ: WITHDRAW ASSERTION TESTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Fuzz test: withdraw assertion with various amounts (INV-2, ACC-1)
    function testFuzz_AssertionWithdrawIntegrity(uint256 depositAmount, uint256 withdrawRatio) public {
        // Bound inputs
        depositAmount = bound(depositAmount, MIN_DEPOSIT, MAX_DEPOSIT);
        withdrawRatio = bound(withdrawRatio, 1, 100); // 1-100% of available amount

        // Make deposit
        uint256 precommitment = 12345;
        vm.prank(depositor);
        entrypoint.deposit{value: depositAmount}(precommitment);

        // Calculate amount in pool after vetting fee
        uint256 amountInPool = depositAmount - (depositAmount * VETTING_FEE_BPS / 10_000);

        // Calculate withdrawal amount based on ratio
        uint256 withdrawAmount = (amountInPool * withdrawRatio) / 100;
        if (withdrawAmount == 0) withdrawAmount = 1; // Minimum withdrawal

        // Generate unique nullifier
        uint256 nullifierHash = uint256(keccak256(abi.encode("nullifier", nullifierCounter++)));

        IPrivacyPool.Withdrawal memory withdrawal = IPrivacyPool.Withdrawal({
            processooor: relayer,
            data: ""
        });

        uint256 context = uint256(keccak256(abi.encode(withdrawal, pool.SCOPE()))) % SNARK_SCALAR_FIELD;
        uint256 currentRoot = pool.currentRoot();

        ProofLib.WithdrawProof memory proof = ProofLib.WithdrawProof({
            pA: [uint256(0), uint256(0)],
            pB: [[uint256(0), uint256(0)], [uint256(0), uint256(0)]],
            pC: [uint256(0), uint256(0)],
            pubSignals: [
                uint256(222222), // new commitment
                nullifierHash,
                withdrawAmount,
                currentRoot,
                uint256(1), // state tree depth
                uint256(1), // asp root
                uint256(1), // asp tree depth
                context
            ]
        });

        cl.assertion(
            address(pool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionWithdrawIntegrity.selector
        );

        vm.prank(relayer);
        pool.withdraw(withdrawal, proof);

        assertTrue(pool.nullifierHashes(nullifierHash));
    }

    /*///////////////////////////////////////////////////////////////
                    FUZZ: RAGEQUIT ASSERTION TESTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Fuzz test: ragequit assertion with various deposit amounts (INV-2, INV-6, ACC-1)
    function testFuzz_AssertionRagequitIntegrity(uint256 depositAmount) public {
        // Bound deposit amount
        depositAmount = bound(depositAmount, MIN_DEPOSIT, MAX_DEPOSIT);

        // Make deposit
        uint256 precommitment = 12345;
        vm.prank(depositor);
        uint256 commitment = entrypoint.deposit{value: depositAmount}(precommitment);

        // Calculate amount in pool after vetting fee
        uint256 amountInPool = depositAmount - (depositAmount * VETTING_FEE_BPS / 10_000);
        uint256 label = uint256(keccak256(abi.encodePacked(pool.SCOPE(), uint256(1)))) % SNARK_SCALAR_FIELD;

        // Generate unique nullifier
        uint256 nullifierHash = uint256(keccak256(abi.encode("ragequit_nullifier", nullifierCounter++)));

        ProofLib.RagequitProof memory proof = ProofLib.RagequitProof({
            pA: [uint256(0), uint256(0)],
            pB: [[uint256(0), uint256(0)], [uint256(0), uint256(0)]],
            pC: [uint256(0), uint256(0)],
            pubSignals: [
                commitment,
                nullifierHash,
                amountInPool,
                label
            ]
        });

        uint256 rootBefore = pool.currentRoot();

        cl.assertion(
            address(pool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionRagequitIntegrity.selector
        );

        vm.prank(depositor);
        pool.ragequit(proof);

        // Verify post-conditions
        assertEq(pool.currentRoot(), rootBefore, "Root should not change on ragequit");
        assertTrue(pool.nullifierHashes(nullifierHash), "Nullifier should be spent");
    }

    /*///////////////////////////////////////////////////////////////
                    FUZZ: COMBINED OPERATIONS
    //////////////////////////////////////////////////////////////*/

    /// @notice Fuzz test: deposit followed by withdrawal
    function testFuzz_AssertionDepositThenWithdraw(uint256 depositAmount) public {
        depositAmount = bound(depositAmount, MIN_DEPOSIT, MAX_DEPOSIT);

        // Test deposit assertion
        uint256 precommitment = 12345;

        cl.assertion(
            address(pool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionDepositIntegrity.selector
        );

        vm.prank(depositor);
        entrypoint.deposit{value: depositAmount}(precommitment);

        // Calculate withdrawal amount
        uint256 amountInPool = depositAmount - (depositAmount * VETTING_FEE_BPS / 10_000);
        uint256 withdrawAmount = amountInPool / 2;

        // Generate unique nullifier
        uint256 nullifierHash = uint256(keccak256(abi.encode("combined_nullifier", nullifierCounter++)));

        IPrivacyPool.Withdrawal memory withdrawal = IPrivacyPool.Withdrawal({
            processooor: relayer,
            data: ""
        });

        uint256 context = uint256(keccak256(abi.encode(withdrawal, pool.SCOPE()))) % SNARK_SCALAR_FIELD;
        uint256 currentRoot = pool.currentRoot();

        ProofLib.WithdrawProof memory proof = ProofLib.WithdrawProof({
            pA: [uint256(0), uint256(0)],
            pB: [[uint256(0), uint256(0)], [uint256(0), uint256(0)]],
            pC: [uint256(0), uint256(0)],
            pubSignals: [
                uint256(222222),
                nullifierHash,
                withdrawAmount,
                currentRoot,
                uint256(1),
                uint256(1),
                uint256(1),
                context
            ]
        });

        // Test withdraw assertion
        cl.assertion(
            address(pool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionWithdrawIntegrity.selector
        );

        vm.prank(relayer);
        pool.withdraw(withdrawal, proof);
    }

    /// @notice Fuzz test: deposit followed by ragequit
    function testFuzz_AssertionDepositThenRagequit(uint256 depositAmount) public {
        depositAmount = bound(depositAmount, MIN_DEPOSIT, MAX_DEPOSIT);

        // Test deposit assertion
        uint256 precommitment = 12345;

        cl.assertion(
            address(pool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionDepositIntegrity.selector
        );

        vm.prank(depositor);
        uint256 commitment = entrypoint.deposit{value: depositAmount}(precommitment);

        // Prepare ragequit
        uint256 amountInPool = depositAmount - (depositAmount * VETTING_FEE_BPS / 10_000);
        uint256 label = uint256(keccak256(abi.encodePacked(pool.SCOPE(), uint256(1)))) % SNARK_SCALAR_FIELD;
        uint256 nullifierHash = uint256(keccak256(abi.encode("ragequit_combined", nullifierCounter++)));

        ProofLib.RagequitProof memory proof = ProofLib.RagequitProof({
            pA: [uint256(0), uint256(0)],
            pB: [[uint256(0), uint256(0)], [uint256(0), uint256(0)]],
            pC: [uint256(0), uint256(0)],
            pubSignals: [
                commitment,
                nullifierHash,
                amountInPool,
                label
            ]
        });

        uint256 rootBefore = pool.currentRoot();

        // Test ragequit assertion
        cl.assertion(
            address(pool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionRagequitIntegrity.selector
        );

        vm.prank(depositor);
        pool.ragequit(proof);

        assertEq(pool.currentRoot(), rootBefore);
        assertTrue(pool.nullifierHashes(nullifierHash));
    }
}
