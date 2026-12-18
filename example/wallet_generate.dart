import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';

Future<void> main() async {
  final wallet = HdWallet.generate();
  print('mnemonic: ${wallet.mnemonic}');
  final addr0 = await wallet.address(0);
  final addr1 = await wallet.address(1);
  print('account 0: $addr0');
  print('account 1: $addr1');

  final tx = await wallet.sign(0, addr1, BigInt.from(1000));
  print(
      'signed transfer: from=${tx.from} sig_version=${tx.sigVersion} alg=${tx.alg}');
  print('signature bytes: ${tx.signature.length ~/ 2}');
}
