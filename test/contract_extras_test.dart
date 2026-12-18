import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

const _wasmHex =
    '0061736d01000000071c020d71756572795f62616c616e63650000087472616e736665720001';

void main() {
  test('extractWasmExports parses the export section', () {
    final exports = extractWasmExports(fromHex(_wasmHex));
    expect(exports.map((e) => e.name), ['query_balance', 'transfer']);
    expect(exports.every((e) => e.kind == 'function'), isTrue);
  });

  test('abiFromWasmExports infers query/call modes', () {
    final abi = abiFromWasmExports(fromHex(_wasmHex));
    expect(abi.methods.map((m) => m.name), ['query_balance', 'transfer']);
    expect(abi.methods[0].mode, 'query');
    expect(abi.methods[0].key, 'balance');
    expect(abi.methods[1].mode, 'call');
  });

  test('signContractCallWithWallet signs the contract-call message', () async {
    late String received;
    final call = await signContractCallWithWallet((msg) async {
      received = msg;
      return '0xdeadbeef';
    }, 'ab' * 32, 'abc.sp', 'transfer', 'a=1', 7, 1,
        timestampMs: 1700000000000);
    expect(
        received, 'spc-contract-call-v1|1|abc.sp|transfer|a=1|1700000000000|7');
    expect(call.callerSignature, 'deadbeef');
    expect(call.callerPubkey, 'ab' * 32);
    expect(call.callerNonce, 7);
  });

  test('kemEnvelopeLen/kemEnvelopePlaintextLen aliases work', () {
    expect(kemEnvelopeLen(50), envelopeLen(50));
    expect(
        kemEnvelopePlaintextLen(
            kemWrapVersion == 1 ? fromHex('00') : fromHex('00')),
        isNull);
  });
}
