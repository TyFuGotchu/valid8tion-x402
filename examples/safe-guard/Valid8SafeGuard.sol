// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @notice Gnosis Safe Guard interface. Matches Safe's BaseGuard call shape.
interface IGuard {
    function checkTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address msgSender
    ) external;

    function checkAfterExecution(bytes32 txHash, bool success) external;
}

abstract contract BaseGuard is IGuard, IERC165 {
    function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
        return interfaceId == type(IGuard).interfaceId || interfaceId == type(IERC165).interfaceId;
    }
}

/// @title Valid8SafeGuard
/// @notice Pre-settlement treasury guard for Gnosis Safe multisig agent treasuries on any EVM chain.
/// @dev Attach with Safe.setGuard(guard). The Safe calls configure(valid8Signer) first.
/// The guard gates:
///   - native transfers (value > 0)
///   - ERC-20 transfer, transferFrom (from == Safe), and approve calls to any token
///   - DELEGATECALL to any target not explicitly allowlisted by the Safe
/// Every gated action needs a valid, unexpired, single-use EIP-712 ClearancePass registered by the Safe.
///
/// EIP-712 parity with the Phase 1 ClearancePass signer:
///   name: "Valid8KernelHook", version: "1", chainId: block.chainid, verifyingContract: address(this)
///   ClearancePass(address smartAccount,address target,address token,uint256 maxAmount,uint64 validUntil,bytes32 nonce)
/// The verifyingContract field binds the pass to this guard address and block.chainid.
contract Valid8SafeGuard is BaseGuard {
    // ---------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------

    /// @notice Valid8 live EVM ECDSA signer. The Safe can rotate this per Safe.
    address public constant DEFAULT_VALID8_SIGNER =
        0x322d97c9a57B828808950c74ab8e091812FFb41e;

    address public constant NATIVE_ASSET = address(0);

    uint8 internal constant OPERATION_CALL = 0;
    uint8 internal constant OPERATION_DELEGATECALL = 1;

    bytes4 internal constant TRANSFER_SELECTOR = bytes4(0xa9059cbb);
    bytes4 internal constant TRANSFER_FROM_SELECTOR = bytes4(0x23b872dd);
    bytes4 internal constant APPROVE_SELECTOR = bytes4(0x095ea7b3);
    bytes4 internal constant REGISTER_CLEARANCE_PASS_SELECTOR =
        bytes4(keccak256("registerClearancePass((address,address,address,uint256,uint64,bytes32),bytes)"));
    bytes4 internal constant CONFIGURE_SELECTOR =
        bytes4(keccak256("configure(address)"));

    // ---------------------------------------------------------------------
    // EIP-712
    // ---------------------------------------------------------------------

    string public constant EIP712_NAME = "Valid8KernelHook";
    string public constant EIP712_VERSION = "1";

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant CLEARANCE_PASS_TYPEHASH =
        keccak256("ClearancePass(address smartAccount,address target,address token,uint256 maxAmount,uint64 validUntil,bytes32 nonce)");

    uint256 internal constant ECDSA_LOW_S_MAX =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // ---------------------------------------------------------------------
    // Types and storage
    // ---------------------------------------------------------------------

    struct ClearancePass {
        address smartAccount;
        address target;
        address token;
        uint256 maxAmount;
        uint64 validUntil;
        bytes32 nonce;
    }

    struct SafeConfig {
        address valid8Signer;
        bool initialized;
    }

    enum GuardKind {
        None,
        Native,
        Token
    }

    struct GuardedAction {
        GuardKind kind;
        address asset;
        address recipient;
        uint256 amount;
    }

    mapping(address => SafeConfig) public configs;
    mapping(address => mapping(address => bool)) public delegateCallAllowlist;
    mapping(address => mapping(bytes32 => bool)) public usedNonces;
    mapping(address => ClearancePass) public pendingPass;
    mapping(address => bytes) private _pendingSignature;

    // ---------------------------------------------------------------------
    // Events and errors
    // ---------------------------------------------------------------------

    event GuardConfigured(address indexed safe, address valid8Signer);
    event Valid8SignerRotated(
        address indexed safe,
        address indexed previousSigner,
        address indexed newSigner
    );
    event DelegateCallAllowlistUpdated(address indexed safe, address indexed target, bool allowed);
    event ClearancePassRegistered(
        address indexed safe,
        bytes32 indexed nonce,
        address target,
        address token,
        uint256 maxAmount,
        uint64 validUntil
    );
    event ClearancePassConsumed(
        address indexed safe,
        bytes32 indexed nonce,
        address target,
        address token,
        address recipient,
        uint256 amount
    );

    error ZeroAddress();
    error GuardNotConfigured(address safe);
    error GuardAlreadyConfigured(address safe);
    error UnauthorizedDelegateCall(address safe, address target);
    error UnsupportedOperation(uint8 operation);
    error MultipleGuardedActions(uint256 count);
    error MixedNativeTokenCall();
    error PassRequired();
    error PassAccountMismatch(address expected, address actual);
    error PassExpired(uint64 validUntil, uint256 timestamp);
    error PassAlreadyUsed(bytes32 nonce);
    error InvalidTokenCalldata(uint256 length);
    error UnsupportedTransferFrom(address expectedFrom, address actualFrom);
    error SignatureLengthInvalid(uint256 length);
    error SignatureVInvalid(uint8 v);
    error SignatureSInvalid(uint256 s);
    error SignatureSignerZero();
    error SignerMismatch(address expected, address recovered);
    error RecipientMismatch(address expected, address actual);
    error AssetMismatch(address expected, address actual);
    error AmountExceedsMax(uint256 maxAmount, uint256 amount);

    // ---------------------------------------------------------------------
    // Safe configuration
    // ---------------------------------------------------------------------

    /// @notice Initialize the guard for the calling Safe. Uses DEFAULT_VALID8_SIGNER when zero is passed.
    function configure(address valid8Signer) external {
        if (configs[msg.sender].initialized) revert GuardAlreadyConfigured(msg.sender);
        address signer = valid8Signer == address(0) ? DEFAULT_VALID8_SIGNER : valid8Signer;
        configs[msg.sender] = SafeConfig({valid8Signer: signer, initialized: true});
        emit GuardConfigured(msg.sender, signer);
    }

    /// @notice Rotate the active Valid8 signer for the calling Safe.
    function rotateValid8Signer(address newSigner) external {
        SafeConfig storage cfg = configs[msg.sender];
        if (!cfg.initialized) revert GuardNotConfigured(msg.sender);
        if (newSigner == address(0)) revert ZeroAddress();
        address previous = cfg.valid8Signer;
        cfg.valid8Signer = newSigner;
        emit Valid8SignerRotated(msg.sender, previous, newSigner);
    }

    /// @notice Allow or block DELEGATECALL from the calling Safe to a target.
    function setDelegateCallAllowed(address target, bool allowed) external {
        if (!configs[msg.sender].initialized) revert GuardNotConfigured(msg.sender);
        if (target == address(0)) revert ZeroAddress();
        delegateCallAllowlist[msg.sender][target] = allowed;
        emit DelegateCallAllowlistUpdated(msg.sender, target, allowed);
    }

    // ---------------------------------------------------------------------
    // Clearance pass registration
    // ---------------------------------------------------------------------

    /// @notice Register a Valid8-signed EIP-712 ClearancePass for the calling Safe.
    function registerClearancePass(ClearancePass calldata pass, bytes calldata signature) external {
        SafeConfig storage cfg = configs[msg.sender];
        if (!cfg.initialized) revert GuardNotConfigured(msg.sender);
        if (pass.smartAccount != msg.sender) revert PassAccountMismatch(msg.sender, pass.smartAccount);
        if (pass.target == address(0)) revert ZeroAddress();
        if (block.timestamp > pass.validUntil) revert PassExpired(pass.validUntil, block.timestamp);
        if (usedNonces[msg.sender][pass.nonce]) revert PassAlreadyUsed(pass.nonce);

        ClearancePass memory passMem = pass;
        bytes memory signatureMem = signature;
        _verifySigner(cfg.valid8Signer, passMem, signatureMem);

        pendingPass[msg.sender] = passMem;
        _pendingSignature[msg.sender] = signatureMem;
        emit ClearancePassRegistered(
            msg.sender,
            pass.nonce,
            pass.target,
            pass.token,
            pass.maxAmount,
            pass.validUntil
        );
    }

    // ---------------------------------------------------------------------
    // Safe Guard checks
    // ---------------------------------------------------------------------

    /// @notice Gate an outgoing Safe transaction before execution.
    function checkTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256,
        uint256,
        uint256,
        address,
        address payable,
        bytes memory,
        address
    ) external override {
        address safe = msg.sender;
        SafeConfig storage cfg = configs[safe];

        if (!cfg.initialized) {
            // Permit only the self-call that configures this guard.
            if (
                operation == OPERATION_CALL && to == address(this) && value == 0
                    && data.length >= 4 && bytes4(data[:4]) == CONFIGURE_SELECTOR
            ) {
                return;
            }
            revert GuardNotConfigured(safe);
        }

        if (operation == OPERATION_DELEGATECALL) {
            if (delegateCallAllowlist[safe][to]) return;
            revert UnauthorizedDelegateCall(safe, to);
        }
        if (operation != OPERATION_CALL) revert UnsupportedOperation(operation);

        bytes memory callData = data;

        // Registration self-call is allowed and does not consume a pass.
        if (
            to == address(this) && value == 0 && callData.length >= 4
                && _selector(callData) == REGISTER_CLEARANCE_PASS_SELECTOR
        ) {
            return;
        }

        GuardedAction memory action = _classify(to, value, callData, safe);
        if (action.kind == GuardKind.None) return;
        _verifyAndConsume(safe, cfg, action);
    }

    /// @notice Called by the Safe after execution. Consumption happens in checkTransaction.
    function checkAfterExecution(bytes32, bool) external override {}

    // ---------------------------------------------------------------------
    // EIP-712 helpers (public for offchain/test parity)
    // ---------------------------------------------------------------------

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                keccak256(bytes(EIP712_NAME)),
                keccak256(bytes(EIP712_VERSION)),
                block.chainid,
                address(this)
            )
        );
    }

    function hashClearancePass(ClearancePass calldata pass) external view returns (bytes32) {
        ClearancePass memory passMem = pass;
        return _hashClearancePass(passMem);
    }

    // ---------------------------------------------------------------------
    // Internal verification
    // ---------------------------------------------------------------------

    function _hashClearancePass(ClearancePass memory pass) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                CLEARANCE_PASS_TYPEHASH,
                pass.smartAccount,
                pass.target,
                pass.token,
                pass.maxAmount,
                pass.validUntil,
                pass.nonce
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function _verifySigner(address expectedSigner, ClearancePass memory pass, bytes memory signature)
        internal
        view
    {
        address recovered = _recoverStrict(_hashClearancePass(pass), signature);
        if (recovered != expectedSigner) revert SignerMismatch(expectedSigner, recovered);
    }

    function _recoverStrict(bytes32 digest, bytes memory signature)
        internal
        pure
        returns (address recovered)
    {
        if (signature.length != 65) revert SignatureLengthInvalid(signature.length);

        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(signature, 0x20))
            s := mload(add(signature, 0x40))
            v := byte(0, mload(add(signature, 0x60)))
        }

        if (v != 27 && v != 28) revert SignatureVInvalid(v);
        if (uint256(s) > ECDSA_LOW_S_MAX) revert SignatureSInvalid(uint256(s));

        recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0)) revert SignatureSignerZero();
    }

    function _verifyAndConsume(
        address safe,
        SafeConfig storage cfg,
        GuardedAction memory action
    ) internal {
        ClearancePass memory pass = pendingPass[safe];
        bytes memory signature = _pendingSignature[safe];
        if (pass.smartAccount == address(0) || signature.length == 0) revert PassRequired();

        if (pass.smartAccount != safe) revert PassAccountMismatch(safe, pass.smartAccount);
        if (action.asset != pass.token) revert AssetMismatch(pass.token, action.asset);
        if (action.recipient != pass.target) revert RecipientMismatch(pass.target, action.recipient);
        if (action.amount > pass.maxAmount) revert AmountExceedsMax(pass.maxAmount, action.amount);
        if (block.timestamp > pass.validUntil) revert PassExpired(pass.validUntil, block.timestamp);
        if (usedNonces[safe][pass.nonce]) revert PassAlreadyUsed(pass.nonce);

        _verifySigner(cfg.valid8Signer, pass, signature);

        usedNonces[safe][pass.nonce] = true;
        delete pendingPass[safe];
        delete _pendingSignature[safe];
        emit ClearancePassConsumed(
            safe,
            pass.nonce,
            pass.target,
            pass.token,
            action.recipient,
            action.amount
        );
    }

    function _classify(address to, uint256 value, bytes memory callData, address safe)
        internal
        pure
        returns (GuardedAction memory action)
    {
        action.kind = GuardKind.None;

        if (value > 0) {
            if (callData.length >= 4 && _isTokenSelector(_selector(callData))) {
                revert MixedNativeTokenCall();
            }
            if (to == address(0)) revert ZeroAddress();
            action.kind = GuardKind.Native;
            action.asset = NATIVE_ASSET;
            action.recipient = to;
            action.amount = value;
            return action;
        }

        if (callData.length < 4) return action;
        bytes4 selector = _selector(callData);
        if (!_isTokenSelector(selector)) return action;
        if (to == address(0)) revert ZeroAddress();

        if (selector == TRANSFER_SELECTOR || selector == APPROVE_SELECTOR) {
            if (callData.length != 68) revert InvalidTokenCalldata(callData.length);
            address tokenRecipient;
            uint256 tokenAmount;
            assembly ("memory-safe") {
                tokenRecipient := and(
                    mload(add(callData, 36)),
                    0xffffffffffffffffffffffffffffffffffffffff
                )
                tokenAmount := mload(add(callData, 68))
            }
            action.kind = GuardKind.Token;
            action.asset = to;
            action.recipient = tokenRecipient;
            action.amount = tokenAmount;
            return action;
        }

        if (callData.length != 100) revert InvalidTokenCalldata(callData.length);
        address fromAddress;
        address transferRecipient;
        uint256 transferAmount;
        assembly ("memory-safe") {
            fromAddress := and(
                mload(add(callData, 36)),
                0xffffffffffffffffffffffffffffffffffffffff
            )
            transferRecipient := and(
                mload(add(callData, 68)),
                0xffffffffffffffffffffffffffffffffffffffff
            )
            transferAmount := mload(add(callData, 100))
        }
        if (fromAddress != safe) revert UnsupportedTransferFrom(safe, fromAddress);
        action.kind = GuardKind.Token;
        action.asset = to;
        action.recipient = transferRecipient;
        action.amount = transferAmount;
        return action;
    }

    function _isTokenSelector(bytes4 selector) internal pure returns (bool) {
        return selector == TRANSFER_SELECTOR || selector == TRANSFER_FROM_SELECTOR
            || selector == APPROVE_SELECTOR;
    }

    function _selector(bytes memory data) internal pure returns (bytes4 selector) {
        if (data.length < 4) return bytes4(0);
        assembly ("memory-safe") {
            selector := mload(add(data, 32))
        }
    }
}
