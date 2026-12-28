// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

/// @notice Minimal ERC-7579 module interfaces. No external imports are required.
interface IERC7579Module {
    function onInstall(bytes calldata data) external payable;
    function onUninstall(bytes calldata data) external payable;
    function isModuleType(uint256 moduleTypeId) external view returns (bool);
    function isInitialized(address smartAccount) external view returns (bool);
}

/// @notice ERC-7579 hook interface (MODULE_TYPE_HOOK = 4).
interface IERC7579Hook is IERC7579Module {
    function preCheck(address msgSender, uint256 msgValue, bytes calldata msgData)
        external
        payable
        returns (bytes memory hookData);

    function postCheck(bytes calldata hookData) external payable;
}

/// @title Valid8UniversalHook
/// @notice Universal pre-settlement circuit breaker for ERC-7579 smart accounts on any EVM chain.
/// @dev Works with ZeroDev Kernel, Rhinestone, Safe7579, and Biconomy Nexus. Guards:
///   - any ERC-20 transfer(address,uint256), transferFrom(address,address,uint256), approve(address,uint256)
///   - native gas token transfers (call value > 0, asset = address(0))
///   - single executions and ERC-7579 batch executions (a hidden guarded call in a batch reverts)
///
/// EIP-712 parity with the Phase 1 ClearancePass signer:
///   name: "Valid8KernelHook", version: "1", chainId: block.chainid, verifyingContract: address(this)
///   ClearancePass(address smartAccount,address target,address token,uint256 maxAmount,uint64 validUntil,bytes32 nonce)
/// The shared name/version keeps signatures issued by POST /api/x402/authorize-intent usable. The
/// verifyingContract field binds each pass to this hook address and block.chainid.
contract Valid8UniversalHook is IERC7579Hook {
    // ---------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------

    uint256 public constant MODULE_TYPE_HOOK = 4;

    /// @notice Valid8 live EVM ECDSA signer. The smart account owner can rotate this per account.
    address public constant DEFAULT_VALID8_SIGNER =
        0x322d97c9a57B828808950c74ab8e091812FFb41e;

    /// @notice Native gas token sentinel used as ClearancePass.token for native transfers.
    address public constant NATIVE_ASSET = address(0);

    bytes1 internal constant CALLTYPE_SINGLE = bytes1(0x00);
    bytes1 internal constant CALLTYPE_BATCH = bytes1(0x01);

    bytes4 internal constant EXECUTE_SELECTOR = bytes4(0xe9ae5c53); // execute(bytes32,bytes)
    bytes4 internal constant EXECUTE_FROM_EXECUTOR_SELECTOR = bytes4(0xd691c964); // executeFromExecutor(bytes32,bytes)
    bytes4 internal constant TRANSFER_SELECTOR = bytes4(0xa9059cbb); // transfer(address,uint256)
    bytes4 internal constant TRANSFER_FROM_SELECTOR = bytes4(0x23b872dd); // transferFrom(address,address,uint256)
    bytes4 internal constant APPROVE_SELECTOR = bytes4(0x095ea7b3); // approve(address,uint256)
    bytes4 internal constant REGISTER_CLEARANCE_PASS_SELECTOR =
        bytes4(keccak256("registerClearancePass((address,address,address,uint256,uint64,bytes32),bytes)"));

    // ---------------------------------------------------------------------
    // EIP-712
    // ---------------------------------------------------------------------

    string public constant EIP712_NAME = "Valid8KernelHook";
    string public constant EIP712_VERSION = "1";

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant CLEARANCE_PASS_TYPEHASH =
        keccak256("ClearancePass(address smartAccount,address target,address token,uint256 maxAmount,uint64 validUntil,bytes32 nonce)");

    /// @notice EIP-2 low-s upper bound: secp256k1n / 2.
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

    struct AccountConfig {
        address valid8Signer;
        address owner;
        bool initialized;
    }

    /// @notice ERC-7579 execution tuple used by batch executions.
    struct Execution {
        address target;
        uint256 value;
        bytes callData;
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

    /// @notice Per-smart-account hook config.
    mapping(address => AccountConfig) public configs;

    /// @notice Per-account consumed nonce registry.
    mapping(address => mapping(bytes32 => bool)) public usedNonces;

    /// @notice Pending ClearancePass registered by a smart account for its next guarded execution.
    mapping(address => ClearancePass) public pendingPass;

    mapping(address => bytes) private _pendingSignature;

    // ---------------------------------------------------------------------
    // Events and errors
    // ---------------------------------------------------------------------

    event HookInstalled(address indexed smartAccount, address valid8Signer, address owner);
    event HookUninstalled(address indexed smartAccount);
    event Valid8SignerRotated(
        address indexed smartAccount,
        address indexed previousSigner,
        address indexed newSigner
    );
    event ClearancePassRegistered(
        address indexed smartAccount,
        bytes32 indexed nonce,
        address target,
        address token,
        uint256 maxAmount,
        uint64 validUntil
    );
    event ClearancePassConsumed(
        address indexed smartAccount,
        bytes32 indexed nonce,
        address target,
        address token,
        address recipient,
        uint256 amount
    );

    error ZeroAddress();
    error HookAlreadyInitialized(address smartAccount);
    error HookNotInitialized(address smartAccount);
    error InvalidInitData(uint256 length);
    error NotAccountOwner(address caller, address owner);
    error UnsupportedExecutionSelector(bytes4 selector);
    error InvalidExecutionCalldata();
    error EmptyBatch();
    error UnsupportedCallType(bytes1 callType);
    error RegistrationInBatch();
    error MultipleGuardedActions(uint256 count);
    error MixedNativeTokenCall();
    error PassRequired();
    error PassAccountMismatch(address expected, address actual);
    error PassExpired(uint64 validUntil, uint256 timestamp);
    error PassAlreadyUsed(bytes32 nonce);
    error UnsupportedTokenSelector(bytes4 selector);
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
    // ERC-7579 module lifecycle
    // ---------------------------------------------------------------------

    /// @notice Install the hook for the calling smart account.
    /// @dev `data` may be:
    ///   - empty: use DEFAULT_VALID8_SIGNER and owner = msg.sender
    ///   - abi.encode(address valid8Signer): custom signer, owner = msg.sender
    ///   - abi.encode(address valid8Signer, address owner): custom signer and owner
    /// Kernel passes hook init data after its leading 0xff flag; Kernel strips that flag.
    function onInstall(bytes calldata data) external payable override {
        if (configs[msg.sender].initialized) revert HookAlreadyInitialized(msg.sender);

        address valid8Signer = DEFAULT_VALID8_SIGNER;
        address owner = msg.sender;
        if (data.length == 32) {
            valid8Signer = abi.decode(data, (address));
        } else if (data.length == 64) {
            (valid8Signer, owner) = abi.decode(data, (address, address));
        } else if (data.length != 0) {
            revert InvalidInitData(data.length);
        }
        if (valid8Signer == address(0) || owner == address(0)) revert ZeroAddress();

        configs[msg.sender] = AccountConfig({
            valid8Signer: valid8Signer,
            owner: owner,
            initialized: true
        });
        emit HookInstalled(msg.sender, valid8Signer, owner);
    }

    /// @notice Uninstall the hook and clear the pending pass. Consumed nonces stay recorded.
    function onUninstall(bytes calldata) external payable override {
        if (!configs[msg.sender].initialized) revert HookNotInitialized(msg.sender);
        delete configs[msg.sender];
        delete pendingPass[msg.sender];
        delete _pendingSignature[msg.sender];
        emit HookUninstalled(msg.sender);
    }

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == MODULE_TYPE_HOOK;
    }

    function isInitialized(address smartAccount) external view override returns (bool) {
        return configs[smartAccount].initialized;
    }

    /// @notice Rotate the active Valid8 signer for a smart account. Callable only by the account owner.
    function rotateValid8Signer(address smartAccount, address newSigner) external {
        AccountConfig storage cfg = configs[smartAccount];
        if (!cfg.initialized) revert HookNotInitialized(smartAccount);
        if (msg.sender != cfg.owner) revert NotAccountOwner(msg.sender, cfg.owner);
        if (newSigner == address(0)) revert ZeroAddress();

        address previous = cfg.valid8Signer;
        cfg.valid8Signer = newSigner;
        emit Valid8SignerRotated(smartAccount, previous, newSigner);
    }

    // ---------------------------------------------------------------------
    // Clearance pass registration
    // ---------------------------------------------------------------------

    /// @notice Register a Valid8-signed EIP-712 ClearancePass for the caller smart account.
    function registerClearancePass(ClearancePass calldata pass, bytes calldata signature) external {
        AccountConfig storage cfg = configs[msg.sender];
        if (!cfg.initialized) revert HookNotInitialized(msg.sender);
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
    // ERC-7579 hook checks
    // ---------------------------------------------------------------------

    /// @notice Verify (and consume) the pending pass before single or batch execution.
    function preCheck(address, uint256, bytes calldata msgData)
        external
        payable
        override
        returns (bytes memory)
    {
        address smartAccount = msg.sender;
        AccountConfig storage cfg = configs[smartAccount];
        if (!cfg.initialized) revert HookNotInitialized(smartAccount);
        if (msgData.length < 4) revert InvalidExecutionCalldata();

        bytes4 selector = bytes4(msgData[:4]);
        if (selector != EXECUTE_SELECTOR && selector != EXECUTE_FROM_EXECUTOR_SELECTOR) {
            revert UnsupportedExecutionSelector(selector);
        }

        (bytes32 mode, bytes memory executionCalldata) =
            abi.decode(msgData[4:], (bytes32, bytes));
        bytes1 callType = mode[0];

        Execution[] memory calls;
        if (callType == CALLTYPE_SINGLE) {
            calls = new Execution[](1);
            (address target, uint256 value, bytes memory callData) =
                _decodeSingleExecution(executionCalldata);
            calls[0] = Execution({target: target, value: value, callData: callData});
        } else if (callType == CALLTYPE_BATCH) {
            Execution[] memory decoded = abi.decode(executionCalldata, (Execution[]));
            if (decoded.length == 0) revert EmptyBatch();
            calls = decoded;
        } else {
            revert UnsupportedCallType(callType);
        }

        if (calls.length == 1 && _isRegistrationSelfCall(calls[0], address(this))) {
            // Registration-only self-call: permits the agent to register its pass before executing.
            return "";
        }

        GuardedAction memory covered;
        uint256 guardedCount = 0;
        for (uint256 i = 0; i < calls.length; i++) {
            Execution memory call = calls[i];
            if (_isRegistrationSelfCall(call, address(this))) {
                revert RegistrationInBatch();
            }
            GuardedAction memory action = _classify(call, smartAccount);
            if (action.kind != GuardKind.None) {
                guardedCount++;
                if (guardedCount > 1) revert MultipleGuardedActions(guardedCount);
                covered = action;
            }
        }

        if (guardedCount == 1) {
            _verifyAndConsume(smartAccount, cfg, covered);
        }
        return "";
    }

    /// @notice Called by the smart account after execution. No state changes are needed.
    function postCheck(bytes calldata) external payable override {}

    // ---------------------------------------------------------------------
    // EIP-712 helpers (public for offchain/test parity)
    // ---------------------------------------------------------------------

    /// @notice EIP-712 domain separator bound to block.chainid and this hook contract.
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

    /// @dev Strict ECDSA: 65-byte signature, v in {27, 28}, EIP-2 low-s, nonzero recovered address.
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
        address smartAccount,
        AccountConfig storage cfg,
        GuardedAction memory action
    ) internal {
        ClearancePass memory pass = pendingPass[smartAccount];
        bytes memory signature = _pendingSignature[smartAccount];
        if (pass.smartAccount == address(0) || signature.length == 0) revert PassRequired();

        if (pass.smartAccount != smartAccount) revert PassAccountMismatch(smartAccount, pass.smartAccount);
        if (action.asset != pass.token) revert AssetMismatch(pass.token, action.asset);
        if (action.recipient != pass.target) revert RecipientMismatch(pass.target, action.recipient);
        if (action.amount > pass.maxAmount) revert AmountExceedsMax(pass.maxAmount, action.amount);
        if (block.timestamp > pass.validUntil) revert PassExpired(pass.validUntil, block.timestamp);
        if (usedNonces[smartAccount][pass.nonce]) revert PassAlreadyUsed(pass.nonce);

        _verifySigner(cfg.valid8Signer, pass, signature);

        usedNonces[smartAccount][pass.nonce] = true;
        delete pendingPass[smartAccount];
        delete _pendingSignature[smartAccount];
        emit ClearancePassConsumed(
            smartAccount,
            pass.nonce,
            pass.target,
            pass.token,
            action.recipient,
            action.amount
        );
    }

    function _isRegistrationSelfCall(Execution memory call, address hookAddress)
        internal
        pure
        returns (bool)
    {
        return call.target == hookAddress && call.value == 0 && call.callData.length >= 4
            && _selector(call.callData) == REGISTER_CLEARANCE_PASS_SELECTOR;
    }

    function _classify(Execution memory call, address smartAccount)
        internal
        pure
        returns (GuardedAction memory action)
    {
        action.kind = GuardKind.None;

        bytes memory data = call.callData;
        if (call.value > 0) {
            if (data.length >= 4 && _isTokenSelector(_selector(data))) {
                revert MixedNativeTokenCall();
            }
            if (call.target == address(0)) revert ZeroAddress();
            action.kind = GuardKind.Native;
            action.asset = NATIVE_ASSET;
            action.recipient = call.target;
            action.amount = call.value;
            return action;
        }

        if (data.length < 4) return action;
        bytes4 selector = _selector(data);
        if (!_isTokenSelector(selector)) return action;

        if (call.target == address(0)) revert ZeroAddress();

        if (selector == TRANSFER_SELECTOR || selector == APPROVE_SELECTOR) {
            if (data.length != 68) revert InvalidTokenCalldata(data.length);
            address tokenRecipient;
            uint256 tokenAmount;
            assembly ("memory-safe") {
                tokenRecipient := and(
                    mload(add(data, 36)),
                    0xffffffffffffffffffffffffffffffffffffffff
                )
                tokenAmount := mload(add(data, 68))
            }
            action.kind = GuardKind.Token;
            action.asset = call.target;
            action.recipient = tokenRecipient;
            action.amount = tokenAmount;
            return action;
        }

        // transferFrom(address,address,uint256): the executing smart account must be the owner.
        if (data.length != 100) revert InvalidTokenCalldata(data.length);
        address fromAddress;
        address transferRecipient;
        uint256 transferAmount;
        assembly ("memory-safe") {
            fromAddress := and(
                mload(add(data, 36)),
                0xffffffffffffffffffffffffffffffffffffffff
            )
            transferRecipient := and(
                mload(add(data, 68)),
                0xffffffffffffffffffffffffffffffffffffffff
            )
            transferAmount := mload(add(data, 100))
        }
        if (fromAddress != smartAccount) revert UnsupportedTransferFrom(smartAccount, fromAddress);
        action.kind = GuardKind.Token;
        action.asset = call.target;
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

    /// @dev Single-call ERC-7579 executionCalldata is abi.encodePacked(address target, uint256 value, bytes callData).
    function _decodeSingleExecution(bytes memory executionCalldata)
        internal
        pure
        returns (address target, uint256 value, bytes memory callData)
    {
        if (executionCalldata.length < 52) revert InvalidExecutionCalldata();
        assembly ("memory-safe") {
            target := shr(96, mload(add(executionCalldata, 32)))
            value := mload(add(executionCalldata, 52))
        }
        uint256 length = executionCalldata.length - 52;
        callData = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            callData[i] = executionCalldata[i + 52];
        }
    }
}
