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

/// @title BrokenPool_DoubleSpend
/// @notice Mock pool that allows double-spending (doesn't check nullifier)
contract BrokenPool_DoubleSpend {
    mapping(uint256 => bool) public nullifierHashes;
    uint256 public currentRoot = 1;
    uint256 public SCOPE = 12345;

    bool public presetNullifier;

    function setPresetNullifier(bool _preset) external {
        presetNullifier = _preset;
    }

    /// @notice Withdraw that allows double-spend
    function withdraw(
        IPrivacyPool.Withdrawal calldata,
        ProofLib.WithdrawProof calldata proof
    ) external {
        uint256 nullifierHash = proof.pubSignals[1];
        // BUG: If presetNullifier is true, nullifier is already spent but we proceed anyway
        if (presetNullifier) {
            nullifierHashes[nullifierHash] = true; // Pre-spent
        }
        // Do the withdraw (sets nullifier again, but it was already set)
        nullifierHashes[nullifierHash] = true;
        // Send ETH
        payable(msg.sender).transfer(proof.pubSignals[2]);
    }

    receive() external payable {}
}

/// @title BrokenPool_NoNullifierMark
/// @notice Mock pool that forgets to mark nullifier as spent
contract BrokenPool_NoNullifierMark {
    mapping(uint256 => bool) public nullifierHashes;
    uint256 public currentRoot = 1;
    uint256 public SCOPE = 12345;

    /// @notice Withdraw that doesn't mark nullifier as spent (BUG)
    function withdraw(
        IPrivacyPool.Withdrawal calldata,
        ProofLib.WithdrawProof calldata proof
    ) external {
        // BUG: Never sets nullifierHashes[nullifierHash] = true
        payable(msg.sender).transfer(proof.pubSignals[2]);
    }

    receive() external payable {}
}

/// @title BrokenPool_WrongBalance
/// @notice Mock pool that sends wrong amount
contract BrokenPool_WrongBalance {
    mapping(uint256 => bool) public nullifierHashes;
    uint256 public currentRoot = 1;
    uint256 public SCOPE = 12345;

    /// @notice Withdraw that sends more than it should (BUG)
    function withdraw(
        IPrivacyPool.Withdrawal calldata,
        ProofLib.WithdrawProof calldata proof
    ) external {
        uint256 nullifierHash = proof.pubSignals[1];
        nullifierHashes[nullifierHash] = true;
        // BUG: Send extra ETH
        payable(msg.sender).transfer(proof.pubSignals[2] + 0.1 ether);
    }

    receive() external payable {}
}

/// @title BrokenPool_RagequitChangesRoot
/// @notice Mock pool where ragequit changes the root (violates INV-6)
contract BrokenPool_RagequitChangesRoot {
    mapping(uint256 => bool) public nullifierHashes;
    uint256 public currentRoot = 1;
    uint256 public SCOPE = 12345;

    /// @notice Ragequit that modifies root (BUG - violates INV-6)
    function ragequit(ProofLib.RagequitProof calldata proof) external {
        uint256 nullifierHash = proof.pubSignals[1];
        nullifierHashes[nullifierHash] = true;
        // BUG: Ragequit should NOT change root
        currentRoot = 999;
        // Send ETH
        payable(msg.sender).transfer(proof.pubSignals[2]);
    }

    receive() external payable {}
}

/// @title PrivacyPoolAssertionTest
/// @notice Unit tests for PrivacyPoolAssertion - both passing and failing paths
contract PrivacyPoolAssertionTest is Test, CredibleTest {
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
    uint256 constant VETTING_FEE_BPS = 100; // 1%
    uint256 constant MAX_RELAY_FEE_BPS = 150; // 1.5%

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
        vm.deal(depositor, 100 ether);
        vm.deal(relayer, 10 ether);
    }

    /*///////////////////////////////////////////////////////////////
                        PASSING TESTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Test deposit assertion passes: balance increases by exact deposit amount (ACC-1)
    function testAssertionDepositIntegrityPasses() public {
        uint256 depositAmount = 2 ether;
        uint256 precommitment = 12345;

        cl.assertion(
            address(pool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionDepositIntegrity.selector
        );

        vm.prank(depositor);
        entrypoint.deposit{value: depositAmount}(precommitment);
    }

    /// @notice Test withdraw assertion passes: nullifier spent + balance decreases correctly (INV-2, ACC-1)
    function testAssertionWithdrawIntegrityPasses() public {
        // First, make a deposit
        uint256 depositAmount = 2 ether;
        uint256 precommitment = 12345;

        vm.prank(depositor);
        entrypoint.deposit{value: depositAmount}(precommitment);

        // Amount after vetting fee that was deposited to pool
        uint256 amountInPool = depositAmount - (depositAmount * VETTING_FEE_BPS / 10_000);

        // Prepare withdrawal
        uint256 withdrawAmount = amountInPool / 2;
        uint256 nullifierHash = 111111;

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

        cl.assertion(
            address(pool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionWithdrawIntegrity.selector
        );

        vm.prank(relayer);
        pool.withdraw(withdrawal, proof);

        assertTrue(pool.nullifierHashes(nullifierHash));
    }

    /// @notice Test ragequit assertion passes: nullifier spent + root unchanged + balance correct (INV-2, INV-6, ACC-1)
    function testAssertionRagequitIntegrityPasses() public {
        // First, make a deposit
        uint256 depositAmount = 2 ether;
        uint256 precommitment = 12345;

        vm.prank(depositor);
        uint256 commitment = entrypoint.deposit{value: depositAmount}(precommitment);

        uint256 amountInPool = depositAmount - (depositAmount * VETTING_FEE_BPS / 10_000);
        uint256 label = uint256(keccak256(abi.encodePacked(pool.SCOPE(), uint256(1)))) % SNARK_SCALAR_FIELD;
        uint256 nullifierHash = 333333;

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

        assertEq(pool.currentRoot(), rootBefore);
        assertTrue(pool.nullifierHashes(nullifierHash));
    }

    /*///////////////////////////////////////////////////////////////
                        FAILING TESTS (NEGATIVE PATHS)
    //////////////////////////////////////////////////////////////*/

    /// @notice Test assertion fails on double-spend (INV-2: nullifier already spent)
    function testAssertionWithdrawFails_DoubleSpend() public {
        BrokenPool_DoubleSpend brokenPool = new BrokenPool_DoubleSpend();
        vm.deal(address(brokenPool), 10 ether);

        // Pre-set the nullifier as spent
        brokenPool.setPresetNullifier(true);

        uint256 nullifierHash = 111111;
        uint256 withdrawAmount = 1 ether;

        IPrivacyPool.Withdrawal memory withdrawal = IPrivacyPool.Withdrawal({
            processooor: relayer,
            data: ""
        });

        ProofLib.WithdrawProof memory proof = ProofLib.WithdrawProof({
            pA: [uint256(0), uint256(0)],
            pB: [[uint256(0), uint256(0)], [uint256(0), uint256(0)]],
            pC: [uint256(0), uint256(0)],
            pubSignals: [
                uint256(222222),
                nullifierHash,
                withdrawAmount,
                uint256(1), // root
                uint256(1),
                uint256(1),
                uint256(1),
                uint256(1) // context
            ]
        });

        cl.assertion(
            address(brokenPool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionWithdrawIntegrity.selector
        );

        // Use low-level call to check revert without vm.expectRevert depth issues
        (bool success,) = address(brokenPool).call(
            abi.encodeCall(brokenPool.withdraw, (withdrawal, proof))
        );
        assertFalse(success, "Should revert due to double-spend assertion (INV-2)");
    }

    /// @notice Test assertion fails when nullifier not marked as spent (INV-2)
    function testAssertionWithdrawFails_NullifierNotMarked() public {
        BrokenPool_NoNullifierMark brokenPool = new BrokenPool_NoNullifierMark();
        vm.deal(address(brokenPool), 10 ether);

        uint256 nullifierHash = 111111;
        uint256 withdrawAmount = 1 ether;

        IPrivacyPool.Withdrawal memory withdrawal = IPrivacyPool.Withdrawal({
            processooor: relayer,
            data: ""
        });

        ProofLib.WithdrawProof memory proof = ProofLib.WithdrawProof({
            pA: [uint256(0), uint256(0)],
            pB: [[uint256(0), uint256(0)], [uint256(0), uint256(0)]],
            pC: [uint256(0), uint256(0)],
            pubSignals: [
                uint256(222222),
                nullifierHash,
                withdrawAmount,
                uint256(1),
                uint256(1),
                uint256(1),
                uint256(1),
                uint256(1)
            ]
        });

        cl.assertion(
            address(brokenPool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionWithdrawIntegrity.selector
        );

        (bool success,) = address(brokenPool).call(
            abi.encodeCall(brokenPool.withdraw, (withdrawal, proof))
        );
        assertFalse(success, "Should revert due to nullifier not marked assertion (INV-2)");
    }

    /// @notice Test assertion fails on balance mismatch (ACC-1)
    function testAssertionWithdrawFails_BalanceMismatch() public {
        BrokenPool_WrongBalance brokenPool = new BrokenPool_WrongBalance();
        vm.deal(address(brokenPool), 10 ether);

        uint256 nullifierHash = 111111;
        uint256 withdrawAmount = 1 ether;

        IPrivacyPool.Withdrawal memory withdrawal = IPrivacyPool.Withdrawal({
            processooor: relayer,
            data: ""
        });

        ProofLib.WithdrawProof memory proof = ProofLib.WithdrawProof({
            pA: [uint256(0), uint256(0)],
            pB: [[uint256(0), uint256(0)], [uint256(0), uint256(0)]],
            pC: [uint256(0), uint256(0)],
            pubSignals: [
                uint256(222222),
                nullifierHash,
                withdrawAmount,
                uint256(1),
                uint256(1),
                uint256(1),
                uint256(1),
                uint256(1)
            ]
        });

        cl.assertion(
            address(brokenPool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionWithdrawIntegrity.selector
        );

        (bool success,) = address(brokenPool).call(
            abi.encodeCall(brokenPool.withdraw, (withdrawal, proof))
        );
        assertFalse(success, "Should revert due to balance mismatch assertion (ACC-1)");
    }

    /// @notice Test assertion fails when ragequit changes root (INV-6)
    function testAssertionRagequitFails_RootChanged() public {
        BrokenPool_RagequitChangesRoot brokenPool = new BrokenPool_RagequitChangesRoot();
        vm.deal(address(brokenPool), 10 ether);

        uint256 nullifierHash = 333333;
        uint256 ragequitValue = 1 ether;

        ProofLib.RagequitProof memory proof = ProofLib.RagequitProof({
            pA: [uint256(0), uint256(0)],
            pB: [[uint256(0), uint256(0)], [uint256(0), uint256(0)]],
            pC: [uint256(0), uint256(0)],
            pubSignals: [
                uint256(12345), // commitment
                nullifierHash,
                ragequitValue,
                uint256(1) // label
            ]
        });

        cl.assertion(
            address(brokenPool),
            type(PrivacyPoolAssertion).creationCode,
            assertion.assertionRagequitIntegrity.selector
        );

        (bool success,) = address(brokenPool).call(
            abi.encodeCall(brokenPool.ragequit, (proof))
        );
        assertFalse(success, "Should revert due to root change assertion (INV-6)");
    }
}
