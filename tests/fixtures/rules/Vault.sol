// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";

library Pairing {
    function pairing(uint256[12] memory input) internal view returns (bool ok) {
        uint256[1] memory out;
        assembly {
            ok := staticcall(sub(gas(), 2000), 8, input, 384, out, 0x20)
        }
        return ok && out[0] == 1;
    }
}

contract Vault {
    address public owner;

    function withdraw(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external view returns (bool) {
        return ecrecover(digest, v, r, s) == owner;
    }

    function permit(bytes32 digest, bytes calldata sig) external view returns (bool) {
        return ECDSA.recover(digest, sig) == owner;
    }

    function passkey(bytes32 h, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy) external view returns (bool) {
        return P256.verify(h, r, s, qx, qy);
    }

    function verifyProof(uint256[12] memory input) external view returns (bool) {
        return Pairing.pairing(input);
    }

    function blsCheck(bytes memory input) external view returns (bool ok) {
        // EIP-2537 BLS12_PAIRING_CHECK precompile
        (ok, ) = address(0x0f).staticcall(input);
        bytes memory BLS12_PAIRING_CHECK_INPUT = input;
        ok = ok && BLS12_PAIRING_CHECK_INPUT.length > 0;
    }
}
