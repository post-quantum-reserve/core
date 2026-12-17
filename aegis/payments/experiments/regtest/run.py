"""Disposable local integration test. No wallet, chain or recipient arguments."""
import json
import os
import secrets
import subprocess
import tempfile
from pathlib import Path
from decimal import Decimal
from embit.transaction import Transaction, TransactionInput, TransactionOutput
from embit.script import Script
from embit.networks import NETWORKS
from emulator import emulator, public
from adapter import check, sign
from verify import BASE, NETWORK, descriptors, parse, pre_sign, post_sign, require

# (branch, child, satoshis) for each spendable funding output.
CASES = {
    'one': [(0, 12, 90000)],
    'two': [(0, 0, 120000), (0, 1, 80000)],
    'three': [(0, 7, 120000), (1, 0, 30000), (0, 3, 80000)],
}

def spk(address):
    result = Script.from_address(address)
    require(result.script_type() == 'p2wpkh' and result.address(NETWORKS[NETWORK]) == address,
            'expected regtest witness address')
    return result.data


def trial(rpc, call, case):
    plan = CASES[case]
    intent = dict(network=NETWORK, recipient_script=(bytes([0,20])+bytes(range(1,21))).hex(),
                  amount=50000, fee_cap=1000, debit_cap=51000)
    account = public(call,BASE,account=True)

    def derive(branch, index):
        desc = rpc('getdescriptorinfo', f'wpkh({account}/{branch}/{index})')['descriptor']
        address, = rpc('deriveaddresses', desc)
        require(address == public(call,BASE+[branch,index]), 'derivation disagreement')
        return address

    rpc('createwallet','miner')
    miner = rpc('getnewaddress', '', 'bech32')
    rpc('generatetoaddress', 103, miner)
    coins = rpc('listunspent', 100)[:2]
    require(len(coins) == 2 and all(c['amount'] == 50 for c in coins), 'mining setup')
    destinations = [derive(b,i) for b,i,_ in plan]
    # The third case spends a previous output on the internal branch.
    reserve = miner if case == 'three' else derive(1,0)
    amounts = [n for _,_,n in plan]
    def btc_value(n):
        return format(Decimal(n)/10**8, '.8f')
    outputs = [{reserve:btc_value(100*10**8-sum(amounts)-1000)}]
    outputs.extend({a:btc_value(n)} for a,n in zip(destinations,amounts))
    raw = rpc('createrawtransaction', [{'txid':c['txid'],'vout':c['vout']} for c in coins],
              outputs)
    funding = rpc('signrawtransactionwithwallet', raw)
    require(funding['complete'], 'funding')
    prevhex = funding['hex']
    tid = rpc('sendrawtransaction', prevhex)
    block, = rpc('generatetoaddress', 1, miner)
    prev = parse(bytes.fromhex(prevhex))
    require(prev.txid().hex() == tid, 'funding id')
    # The account is fresh. This is its entire prior history.
    used = {o.script_pubkey.data for o in prev.vout}
    index = next(i for i in range(10) if spk(derive(1,i)) not in used)
    change = derive(1,index)
    vin = []
    facts = []
    for (branch, child, expected), addr in zip(plan, destinations):
        path = BASE+[branch,child]
        n, = [n for n,out in enumerate(prev.vout) if out.script_pubkey.data == spk(addr)]
        coin = rpc('gettxout', tid, n)
        amount = prev.vout[n].value
        require(coin['confirmations'] >= 1 and coin['value']*10**8 == amount and
                coin['scriptPubKey']['hex'] == spk(addr).hex(), 'unconfirmed or wrong funding')
        require(amount == expected,'unexpected funding amount')
        facts.append(dict(txid=tid, vout=n, path=path))
        vin.append(TransactionInput(prev.txid(),n))
    intent.update(account=account, inputs=facts, change_index=index)
    descriptor = descriptors(account)
    for desc in descriptor:
        require(rpc('getdescriptorinfo',desc)['descriptor'] == desc, 'descriptor disagreement')
    outputs = [TransactionOutput(intent['amount'],Script(bytes.fromhex(intent['recipient_script']))),
               TransactionOutput(sum(amounts)-intent['amount']-1000,Script(spk(change)))]
    secrets.SystemRandom().shuffle(outputs)
    proposal = Transaction(2,vin,outputs,0)
    evidence = {prev.hash(): bytes.fromhex(prevhex)}
    proposal_raw = proposal.serialize()
    decision = pre_sign(intent, descriptor, evidence, proposal_raw)
    approved = decision.before_sign(proposal_raw)
    signed,packets = sign(call,intent,descriptor,evidence,proposal_raw)
    # Check the originally approved bytes before consulting the session recording.
    tx = post_sign(approved, evidence, signed)
    record = dict(instruction=intent, descriptor=descriptor, account=account, funding=prevhex, funding_block=block, change_index=index,
                  approved=approved.hex(), packets=packets, signed=signed.hex())
    check(record)
    result, = rpc('testmempoolaccept',[signed.hex()])
    require(result['allowed'], 'mempool rejection')
    txid = rpc('sendrawtransaction',signed.hex())
    mined, = rpc('generatetoaddress',1,miner)
    confirmed = rpc('getrawtransaction',txid,1,mined)
    require(confirmed['confirmations'] == 1 and confirmed['hex'] == signed.hex() and
            tx.txid().hex() == txid, 'confirmation mismatch')
    record.update(txid=txid, wtxid=confirmed['hash'], block=mined, confirmations=1,
                  proof=rpc('gettxoutproof',[txid],mined))
    require(rpc('verifytxoutproof',record['proof']) == [txid], 'inclusion')
    return record


def main(root, case):
    options = ['-regtest',f'-datadir={root}','-rpcport=28443']

    def rpc(method, *args):
        cmd = ['bitcoin-cli',*options,'-rpcwait','-rpcwaittimeout=15',method]
        response = subprocess.check_output(cmd+[a if isinstance(a,str) else json.dumps(a)
                                                for a in args],text=True).strip()
        try:
            return json.loads(response,parse_float=Decimal)
        except json.JSONDecodeError:
            return response

    node = subprocess.Popen(['bitcoind',*options,'-networkactive=0','-listen=0','-connect=0',
                             '-dnsseed=0','-printtoconsole=0'])
    try:
        require(rpc('getblockchaininfo')['chain'] == 'regtest' and
                rpc('getnetworkinfo')['version'] == 290000 and
                not rpc('getnetworkinfo')['networkactive'], 'isolated Core 29.0 required')
        with emulator(root) as call:
            return trial(rpc,call,case)
    finally:
        node.terminate()
        node.wait(timeout=30)



if __name__ == '__main__':
    for case in CASES:
        with tempfile.TemporaryDirectory() as d:
            result = main(Path(d), case)
        with open(case+'.json','x') as f:
            json.dump(result,f,indent=2)
            f.write('\n')
        print(case, 'confirmed on isolated regtest',result['block'])
