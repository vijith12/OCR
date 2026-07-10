# from lival import lisencevalidate
import random
import ast
import copy
import re
import time
from datetime import datetime
import math
import numpy as np
import pandas as pd
from itertools import islice
from fastapi import FastAPI, Request, HTTPException, Form
from fastapi.middleware.cors import CORSMiddleware
from pyignite import Client
from pydantic import BaseModel
import json
import os
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.serialization import pkcs12, Encoding, PrivateFormat, NoEncryption
from cryptography.hazmat.backends import default_backend
import traceback
from concurrent.futures import ThreadPoolExecutor
import pyodbc
from sqlalchemy import create_engine
import requests
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESSIV

EncryptedCols= [i.lower() for i in["CustomerId","MobileNo",
        "WalletID","SubWalletID","RemitterCardNumber","RemitterName","remitterAccount","RemitterIFSC",
        "RemitterChannelSpecificData","BeneficiaryChannelSpecificData","BeneficiaryName","BeneficiaryAccount",
        "BeneficiaryIFSC","DeviceID","DeviceIP"]]


class FRMSLogger:
    def __init__(self, endpoint):
        self.endpoint = endpoint
        # print(endpoint)
        self.steps = []

    def pushLog(self):
        try:
            payload = {"log": str(self.steps)}
            requests.post(self.endpoint, json=payload)
        except Exception as e:
            print("Log push failed:", e, "\nLogs:", self.steps)

    def addLog(self, currStep):
        self.steps.append(str(currStep))


def load_config():
    try:
        # with open(r"E:\efrmsAPI\API\FRMSConfig.json", "r") as config_file:
        with open(r"DEPENDENCIES\FRMSConfig.json", "r") as config_file:
            config = json.load(config_file)
        return config
    except Exception as e:
        raise Exception(f"Error loading config file: {str(e)}")


def load_private_key_from_pfx():
    # Load the .pfx file
    if not os.path.exists(PFX_PATH):
        raise FileNotFoundError("The fixed .pfx file path does not exist.")
    with open(PFX_PATH, "rb") as pfx_file:
        pfx_data = pfx_file.read()
    private_key, certificate, additional_certs = pkcs12.load_key_and_certificates(
        pfx_data,
        PFX_PASSWORD.encode(),
        backend=default_backend()
    )
    private_key_pem = private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption()
    )
    return private_key_pem


def decrypt_payload(encrypted_session_key, iv, encrypted_payload, private_key_pemF):
    # Load RSA private key from .pfx file

    private_key = RSA.import_key(private_key_pemF)
    encrypted_session_key = base64.b64decode(encrypted_session_key)
    iv = base64.b64decode(iv)
    encrypted_payload = base64.b64decode(encrypted_payload)
    rsa_cipher = PKCS1_OAEP.new(private_key)
    session_key = rsa_cipher.decrypt(encrypted_session_key)
    # iv = rsa_cipher.decrypt(iv)
    aes_cipher = AES.new(session_key, AES.MODE_GCM, nonce=iv)
    decrypted_payload = aes_cipher.decrypt(encrypted_payload)
    # print(decrypted_payload, decrypted_payload[:-16])
    return decrypted_payload[:-16].decode() if decrypted_payload[:-16].endswith(
        b'}') else decrypted_payload  # returnResponse(data, '100', 'Something went wrong-cannot decrypt', 5, 0, logger)


# MAIN VARIABLES
FRMSConfig = load_config()
PFX_PATH = FRMSConfig['PFX_PATH']
PFX_PASSWORD = FRMSConfig['PFX_PASSWORD']
mccCodes = np.array(FRMSConfig['ValidMCCs'])
private_key_pem = load_private_key_from_pfx()
################################################MakeChannelMapper dynamic
channelMapper = FRMSConfig['ChannelMapper']


import threading
import time

from pyignite import Client


class IgniteClientPool:

    HEARTBEAT_INTERVAL = 200

    def __init__(self, address: str, port: int, pool_size: int):

        self.pool_size = pool_size

        self.clients = []

        self.current_client_index = 0

        self._stop_heartbeat = False

        self.address = address

        self.port = port

        while len(self.clients) < 1:

            try:

                client = Client()

                client.connect(address, port)

                self.clients.append(client)

            except Exception as e:

                print(f"Failed to connect client: {e}")

                time.sleep(30)

        for _ in range(pool_size - 1):

            client = Client()

            try:

                client.connect(address, port)

                self.clients.append(client)

            except Exception as e:

                print(f"Failed to connect client: {e}")

        self.heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            daemon=True
        )

        self.heartbeat_thread.start()

    def _heartbeat_loop(self):

        while not self._stop_heartbeat:

            time.sleep(self.HEARTBEAT_INTERVAL)

            for idx, client in enumerate(self.clients):

                try:

                    list(client.sql("SELECT 1"))

                except Exception as e:

                    print(f"Heartbeat failed: {e}")

                    try:
                        client.close()
                    except:
                        pass

                    try:

                        new_client = Client()

                        new_client.connect(
                            self.address,
                            self.port
                        )

                        self.clients[idx] = new_client

                    except Exception as reconnect_error:

                        print(
                            f"Reconnect failed: "
                            f"{reconnect_error}"
                        )

    def get_client(self):

        client = self.clients[
            self.current_client_index
        ]

        self.current_client_index = (
            self.current_client_index + 1
        ) % len(self.clients)

        return client

    def get_client_len(self):

        return len(self.clients)


client_pool = IgniteClientPool(address=FRMSConfig['igniteIP'], port=int(FRMSConfig['ignitePort']),
                               pool_size=int(FRMSConfig['ignitePoolSize']))


lat_lon_pattern = r"^\(?-?(90(\.0+)?|[1-8]?\d(\.\d+)?),\s*-?(180(\.0+)?|1[0-7]\d(\.\d+)?|\d{1,2}(\.\d+)?)\)?$"
# with open(FRMSConfig['aeskey'], "rb") as f:
key = base64.b64decode(FRMSConfig['aeskey'])
aes_siv = AESSIV(key)


def bytes_serializer(obj):
    if isinstance(obj, (bytes, bytearray)):
        return {"__bytes__": True, "data": base64.b64encode(obj).decode("utf-8")}
    return obj


def encryptData(plaintext):
    if plaintext is None or plaintext == 'None' or plaintext == '':
        return None
    ciphertext = aes_siv.encrypt(associated_data=[], data=plaintext.encode())
    return ciphertext


def decryptData(ciphertext_b64):
    if not ciphertext_b64:
        return None
    ciphertext = ciphertext_b64
    plaintext = aes_siv.decrypt(associated_data=[], data=ciphertext)
    return plaintext.decode()


async def getDataFromTable(query):
    try:
        client = client_pool.get_client()
        # print(query[1],'args')
        if query[1] == (None, None):
            return []
        return client.sql(query[0], query_args=query[1])
    except Exception as e:

        return []


async def balanceCap(currBal, loadAmt, Cap):
    # print(currBal + loadAmt,Cap)
    if currBal + loadAmt > float(Cap):
        return 1
    return 0


async def bringDataFromIgnite(CIF, subWalletType, subWalletID, channel, mcc, country, day_of_week, day_range, sen_ifsc,
                              ben_ifsc, bankid, agentId, beneficiary,txndatetime, EO=None):
    cif = encryptData(CIF)
    swId = encryptData(subWalletID)
    beneficiary = encryptData(beneficiary)

    results = []
    mcc = '0000' if mcc == '0000' else mcc
    datebefore32 = (pd.to_datetime(txndatetime) - timedelta(days=31)).date()
    # print(channel_mapper.get(channel))
    queries = [
        (
            f"""
            SELECT id, channel, lower(column_name) as column_name, operator, value, allowprevent, RiskCategorization,Combination_id, Combination_rank, Combination_operator,DataOperation
            FROM RuleTable 
            WHERE (channel = {channelMapper.get(str(channel))!r} OR channel = 'All') 
            AND appAction = 'Approved' 
            AND status = 'Enabled'

            """, None
        ),
        ("SELECT RiskFactor, currency FROM CountryMaster WHERE country = ?", (country,)),
        ("SELECT nxtmccPred FROM PossiblemccPredictions WHERE AccNumber = ?", (cif,)),
        (
            f"SELECT CIF, channel, transactionType ,paymentmode, P1, P2, P3, P4, P5 FROM prevHistoryTable_{EO}_{bankid} WHERE CIF=?  and bankid=?",
            (cif, bankid)),
        ("SELECT Address FROM AllBankDetails WHERE IFSC IN (?, ?)", (sen_ifsc, ben_ifsc)),
        (
            f"""SELECT count, MinTrxnAmt, MaxTrxnAmt, AvgTrxnAmt, MedianTrxnAmt, ModeAmt, Hr_0, Hr_1, Hr_2, Hr_3, Hr_4, Hr_5, Hr_6, 
            Hr_7, Hr_8, Hr_9, Hr_10, Hr_11, Hr_12, Hr_13, Hr_14, Hr_15, Hr_16, Hr_17, Hr_18, Hr_19, Hr_20, Hr_21, Hr_22, Hr_23 
            FROM CardWisemccwise_{EO}_{bankid} WHERE mcc = ? AND CIF = ?  and bankid=?""",
            (mcc, cif, bankid)),
        (
            f"""SELECT count, MinTrxnAmt, MaxTrxnAmt, AvgTrxnAmt, MedianTrxnAmt, ModeAmt, Hr_0, Hr_1, Hr_2, Hr_3, Hr_4, Hr_5, Hr_6, 
            Hr_7, Hr_8, Hr_9, Hr_10, Hr_11, Hr_12, Hr_13, Hr_14, Hr_15, Hr_16, Hr_17, Hr_18, Hr_19, Hr_20, Hr_21, Hr_22, Hr_23 
            FROM mccwise_{bankid} WHERE mcc = ?  and bankid=?""",
            (mcc, bankid)),
        (
            f"""SELECT count, minamt, maxAmt, AvgAmt, MedianAmt, ModeAmt, Hr_0, Hr_1, Hr_2, Hr_3, Hr_4, Hr_5, Hr_6, Hr_7, Hr_8, Hr_9, 
            Hr_10, Hr_11, Hr_12, Hr_13, Hr_14, Hr_15, Hr_16, Hr_17, Hr_18, Hr_19, Hr_20, Hr_21, Hr_22, Hr_23 
            FROM weekDayAccWise_{EO}_{bankid} WHERE mcc = ? AND CIF = ? AND weekday = ?  and bankid=?""",
            (mcc, cif, day_of_week, bankid)),
        (
            f"""SELECT count, minamt, maxAmt, AvgAmt, MedianAmt, ModeAmt, Hr_0, Hr_1, Hr_2, Hr_3, Hr_4, Hr_5, Hr_6, Hr_7, Hr_8, Hr_9,
            Hr_10, Hr_11, Hr_12, Hr_13, Hr_14, Hr_15, Hr_16, Hr_17, Hr_18, Hr_19, Hr_20, Hr_21, Hr_22, Hr_23
            FROM weekDayWise_{bankid} WHERE mcc = ? AND weekday = ?  and bankid=?""",
            (mcc, day_of_week, bankid)),
        (
            f"""SELECT count, minAmt, maxAmt, avgAmt, medianAmt, modeAmt, Hr_0, Hr_1, Hr_2, Hr_3, Hr_4, Hr_5, Hr_6, Hr_7, Hr_8, Hr_9, 
            Hr_10, Hr_11, Hr_12, Hr_13, Hr_14, Hr_15, Hr_16, Hr_17, Hr_18, Hr_19, Hr_20, Hr_21, Hr_22, Hr_23 
            FROM channelmccWiseDayRange_{bankid} WHERE mcc = ? AND channel = ? AND DayRange = ?  and bankid=?""",
            (mcc, channel, day_range, bankid)),
        (
            f"""SELECT count, MinTrxnAmt, MaxTrxnAmt, AvgTrxnAmt, MedianTrxnAmt, ModeAmt, Hr_0, Hr_1, Hr_2, Hr_3, Hr_4, Hr_5, Hr_6, 
            Hr_7, Hr_8, Hr_9, Hr_10, Hr_11, Hr_12, Hr_13, Hr_14, Hr_15, Hr_16, Hr_17, Hr_18, Hr_19, Hr_20, Hr_21, Hr_22, Hr_23 
            FROM AccountCWisechannelmccwise_{EO}_{bankid} WHERE mcc = ? AND CIF=? and subWalletType =? and subWalletID = ? AND channel = ?  and bankid=?""",
            (mcc, cif, subWalletType, swId, channel, bankid)),
            (f"""select CountAmount,TxnDate from updatedPrevHistoryTable_{EO}_{bankid} where TxnDate >= ? """,(datebefore32,)),
        (f"""select Blockedchannels,
         Blockedmccs,
         BlockedBeneficiaries,
         ForceAllowFrom,
         ForceAllowDuration
         from tbl_BlockedDetails_{bankid} where (CIF = ? or BlockedBeneficiaries=?) 
         order by createdon,ForceAllowFrom desc """, (cif, beneficiary))
        ,(f"""select name,suspiciousValue,blockValue,lookback from AgentTransactionsThresholds""",None)
    ]

    if agentId is not None:
        queries.extend([
            # (Q,(A,)),

        ])

    for q in queries:
        # print(q)
        results.append(list(await getDataFromTable(q)))
    return str(results)


# test and optimze
async def prevCheck(lookback: int, row, channel, logger, filters=None):
    logger.addLog([row, f'lookback-{lookback}'])
    # print('prevCheck',row)
    if filters is None:
        if channel != 'WalletRecharge':
            row = [i for i in row if i[2] == 'DEBIT']
    # print(filters,'FILTERS')
    if filters:
        if 'paymentmode' in filters.keys():
            row =  [i for i in row if i[3] == filters['paymentmode']]
            # print(row[3])
        if 'transactiontype' in filters.keys():
            row =  [i for i in row if i[2] == filters['transactiontype']]
        else:
            if channel != 'WalletRecharge':
                row = [i for i in row if i[2] == 'DEBIT']
    # print(row,'Filtered ROW')
    try:
        CountArr = []
        SumArr = []
        for i in row:
            for j in range(4, 36):
                if channel == 'All':
                    i[j] = eval(i[j]) if i[j] is not None else None
                else:
                    if channel == channelMapper.get(str(i[1])):
                        i[j] = eval(i[j]) if i[j] is not None else None
                        # print(i[j])
        for i in row:
            if channel == 'All':
                for j in range(4,lookback + 5):
                    if i[j] is not None:
                        CountArr.append(i[j][0])
                        SumArr.append(i[j][1])
            else:
                if channel == channelMapper.get(str(i[1])):
                    for j in range(4,lookback + 5):
                        if i[j] is not None:
                            CountArr.append(i[j][0])
                            SumArr.append(i[j][1])

        return sum(CountArr), sum(SumArr)
    except Exception as e:
        logger.addLog(f"Exception: {str(e)}\nTraceback: {traceback.format_exc()}")
        return await returnResponse('', '100', "Error in Fetching Prev Records", (5, None), 0, logger, '')


def mccDailyLimitCheck(txn,filters,channel):
    client = client_pool.get_client()
    query ="""
    select channel,value from mccwiseCA where mcc = ? and cif = ?
    """
    params = (txn['mcc'],encryptData(txn['customerid']))
    if filters.get('transactiontype'):
        query += " and transactiontype = ?"
        params += (filters['transactiontype'],)
    else:
        query += " and transactiontype = 'DEBIT'"

    row = list(client.sql(query,params))
    CountArr = []
    SumArr = []
    if channel == 'All':
        for i in row:
            i[1] = eval(i[1]) if i[1] is not None else None
            CountArr.append(i[1][0])
            SumArr.append(i[1][1])
    else:
        for i in row:
            if channel == channelMapper.get(str(i[0])):
                i[1] = eval(i[1]) if i[1] is not None else None
                CountArr.append(i[1][0])
                SumArr.append(i[1][1])
    return sum(CountArr), sum(SumArr)


# test and optimze
async def evalCombination(i, colMapper, opMapper, rowPrev, logger):
    try:
        riskCat_col = 6
        combination_id_col = 7
        combination_rank_col = 8
        combination_operator_col = 9
        # print('combRuleBegin')
        SenderAccount = colMapper['remitteraccount']  # v
        channel = colMapper['channel']
        Time = colMapper['txndatetime']  # v
        Amount = colMapper['txnamount']  # v

        resultsC = []
        evalstr = []
        logger.addLog(i)
        li = np.unique(i[:, combination_rank_col])
        filterConditions={}
        # get column names
        for r in i:
            filterConditions[str(r[2])]=str(str(r[4]))
        li.sort()
        headID = i[0][0]
        for rank in li:
            # print(evalstr)
            # Find rows where combination_rank matches the current rank
            mask_rank = i[:, combination_rank_col] == rank

            # Retrieve the column value for rows matching the current rank
            column = i[mask_rank, :][
                0, 2].lower()  # Replace 'column_name_index' with the actual index for 'column_name'

            # Subset the array for rows matching both column and combination_rank
            subset_mask = (i[:, 2] == column) & mask_rank  # Replace 'column_name_index' with actual index
            subset_array = i[subset_mask, :].astype(str)
            # id, channel, column_name, operator, value, allowprevent, Combination_id, Combination_rank, Combination_operator "
            if len(subset_array) != 0:
                for row in subset_array:
                    # id, channel, lower(column_name) as column_name, operator, value, allowprevent, RiskCategorization,Combination_id, Combination_rank, Combination_operator,DataOperation
                    rowAP = row[5]
                    rowCO = row[9]
                    rowOp = row[3]
                    rowID = row[0]
                    acchannel = row[1]
                    rowVal = row[4]
                    try:
                        # print("CCCCCCCCCCC", column)
                        decision = '0'
                        if 'limit' not in column:
                            value = colMapper[column]
                        else:
                            value = ''
                        if 'time' in column:
                            if rowOp == 'in range':
                                rowVal = re.sub(r'(\d{2}:\d{2})', r'"\1"', rowVal)
                                t1 = pd.to_datetime(ast.literal_eval(rowVal)[0]).time()
                                t2 = pd.to_datetime(ast.literal_eval(rowVal)[1]).time()
                                # print(t1, t2, value)
                                if (min(t1, t2) <= pd.to_datetime(value).time() <= max(t1,
                                                                                       t2) and rowAP in ['allow',
                                                                                                         'suspicious']) or (
                                        (
                                                min(t1,
                                                    t2) <= pd.to_datetime(
                                            value).time() <= max(
                                            t1,
                                            t2)) and rowAP == 'prevent'):
                                    decision = '1'
                                    evalstr.extend([
                                        decision,
                                        opMapper.get(rowCO) if rowCO != 'null' else opMapper.get(
                                            rowAP)
                                    ])
                                    continue
                            elif rowOp in ['<=', '>=', '<', '>']:
                                rowVal = re.sub(r'(\d{2}:\d{2})', r'"\1"', rowVal)
                                time_condition = eval(
                                    f"pd.to_datetime(value).time() {rowOp} pd.to_datetime(ast.literal_eval(rowVal)).time()")
                                ###print(rank, time_condition)
                                if (time_condition and rowAP == 'prevent') or (
                                        time_condition and rowAP in ['allow', 'suspicious']):
                                    decision = '1'
                                    evalstr.extend([
                                        decision,
                                        opMapper.get(rowCO) if rowCO != 'null' else opMapper.get(
                                            rowAP)
                                    ])
                                    continue
                        else:
                            ###print('here')
                            if 'amount' in column:
                                value = str(value)
                                if rowOp == 'in':
                                    val = [float(x.strip().lstrip('0')) if x.strip().lstrip('0') else 0 for x in
                                           rowVal.replace('"', '').replace('[', '').replace(']', '').split(",")]
                                    rowVal = str(val)
                                    condition = eval(f"{value.strip().lstrip('0')} {rowOp} {ast.literal_eval(rowVal)}")
                                    ###print(rank, condition)
                                elif rowOp == 'in range':

                                    val = [float(x.strip().lstrip('0')) if x.strip().lstrip('0') else 0 for x in
                                           rowVal.replace('"', '').replace('(', '').replace(')', '').split(",")]
                                    rowVal = str(val)
                                    fval = ast.literal_eval(rowVal)
                                    condition = eval(f"{min(fval)} <= {value.strip().lstrip('0')} <= {max(fval)}")
                                    ###print(rank, condition)
                                else:

                                    rowVal = f"{rowVal.strip().lstrip('0')}"
                                    value = f"{value.strip().lstrip('0')}"
                                    condition = eval(f"{value} {rowOp} {(rowVal)}")
                                    # print(value, rowVal, rank, condition,'+++++++++++')
                            elif 'balance' in column:
                                capCheck = await balanceCap(float(colMapper['currentbalance']), float(Amount),
                                                            rowVal)  # v

                                if capCheck:
                                    condition = True
                                else:
                                    condition = False

                            elif 'mcc' in column and 'limit' not in column:
                                if rowOp == '==' or rowOp == '!=':
                                    rowVal = f"'{rowVal[:4]}'"
                                    value = f"'{value}'"
                                    condition = eval(f"{value} {rowOp} {(rowVal)}")
                                    ###print(rank, condition)
                                elif rowOp == 'in':
                                    rowVal = str([x[:4] for x in ast.literal_eval(rowVal)])
                                    value = f"'{value}'"
                                    condition = eval(f"{value} {rowOp} {ast.literal_eval(rowVal)}")
                            elif 'currency' in column:
                                if value in rowVal:
                                    if rowOp not in ['!=', 'not in']:
                                        condition = True
                                    else:
                                        condition = False
                                else:
                                    if rowOp in ['!=', 'not in']:
                                        condition = True
                                    else:
                                        condition = False
                            elif 'limit' in column:
                                val = ast.literal_eval(rowVal)
                                if val[0] == 0:
                                    val = (np.inf, val[1])
                                if val[1] == 0:
                                    val = (val[0], np.inf)
                                # print(val)
                                if 'daily' in column:
                                    if 'mcc' not in column:
                                        # print('DailyCHECK',filterConditions)

                                        limits = await prevCheck(0, rowPrev, acchannel, logger,filterConditions)
                                        # print(limits)
                                    else:
                                        limits = mccDailyLimitCheck(colMapper,filterConditions)

                                    # print(((limits[0] + 1) > val[0]) or ((limits[1] + float(Amount)) > val[1]))
                                    if ((limits[0] + 1) > val[0]) or ((limits[1] + float(Amount)) > val[1]):
                                        decision = '1'
                                        evalstr.extend([
                                            decision,
                                            opMapper.get(rowCO) if rowCO != 'null' else opMapper.get(
                                                rowAP)
                                        ])
                                        ###print(decision)
                                    else:
                                        decision = '0'
                                        evalstr.extend([
                                            decision,
                                            opMapper.get(rowCO) if rowCO != 'null' else opMapper.get(
                                                rowAP)
                                        ])
                                    continue
                                elif 'weekly' in column:
                                    limits = await prevCheck(6, rowPrev, acchannel, logger,filterConditions)
                                    if ((limits[0] + 1) > val[0]) or ((limits[1] + float(Amount)) > val[1]):
                                        decision = '1'
                                        evalstr.extend([
                                            decision,
                                            opMapper.get(rowCO) if rowCO != 'null' else opMapper.get(
                                                rowAP)
                                        ])
                                    else:
                                        decision = '0'
                                        evalstr.extend([
                                            decision,
                                            opMapper.get(rowCO) if rowCO != 'null' else opMapper.get(
                                                rowAP)
                                        ])
                                    continue
                                elif 'monthly' in column:
                                    limits = await prevCheck(29, rowPrev, acchannel, logger,filterConditions)
                                    if ((limits[0] + 1) > val[0]) or ((limits[1] + float(Amount)) > val[1]):
                                        decision = '1'
                                        evalstr.extend([
                                            decision,
                                            opMapper.get(rowCO) if rowCO != 'null' else opMapper.get(
                                                rowAP)
                                        ])
                                    else:
                                        decision = '0'
                                        evalstr.extend([
                                            decision,
                                            opMapper.get(rowCO) if rowCO != 'null' else opMapper.get(
                                                rowAP)
                                        ])
                                    continue

                            elif column not in ['mcc', 'txnamount'] and rowOp == 'in':
                                rowVal = re.sub(r'"(\d+)"', r'\1', rowVal)
                                value = f"'{value}'"
                                condition = eval(f"{value} {rowOp} {ast.literal_eval(rowVal)}")
                                ###print(rank, condition)
                            else:
                                rowVal = f"'{rowVal}'"
                                value = f"'{value}'"
                                if rowOp == 'contains':
                                    condition = eval(f"{rowVal} in {value}")
                                else:
                                    condition = eval(f"{value} {rowOp} {rowVal}")
                                # print(f"{value} {rowOp} {(rowVal)}",'+++++++++++')
                                # print(rank, condition,'+++++++++++')
                            if condition is None:
                                decision = f"INVALID RULE-{rowID}"
                                continue

                            if condition :
                                decision = '1'
                                evalstr.extend([
                                    decision,
                                    opMapper.get(rowCO) if rowCO != 'null' else opMapper.get(
                                        rowAP)
                                ])
                                continue

                    except Exception as e:
                        ###print('here', e)
                        decision = f"INVALID RULE-{rowID}"
                        continue

                    evalstr.extend([
                        decision,
                        opMapper.get(rowCO) if rowCO != 'null' else opMapper.get(
                            rowAP)
                    ])
        if len(subset_array) != 0:
            output = []
            # print(evalstr)
            for i in range(len(evalstr)):
                if evalstr[i] == '|':
                    output.insert(i - 1, '(')
                    output.append(evalstr[i])
                    output.append(evalstr[i + 1])
                    output.append(')')
                else:
                    if evalstr[i - 1] != '|':
                        output.append(evalstr[i])
            res = " ".join(str(x) for x in output[:-1] if x is not None)
            logger.addLog(res)
            logger.addLog(evalstr)
            condition = False
            RiskCategory = None
            if eval(res):
                condition = True
                RiskCategory = True
            if condition:
                if evalstr[-1] == '2':
                    return 2, {'condition': f'comb_{headID}', 'decision': 'NOT ALLOWED'}, RiskCategory
                if evalstr[-1] == '1':
                    return 1, {'condition': f'comb_{headID}', 'decision': 'SUSPICIOUS'}, RiskCategory
        return 0, {'condition': f'comb_{headID}', 'decision': 'ALLOWED'}, RiskCategory

    except Exception as e:
        logger.addLog(f"Exception: {str(e)}\nTraceback: {traceback.format_exc()}")
        print(traceback.format_exc())
        return await returnResponse('', '100', "Error in applying CombinationRule", (5, None), 0, logger, '')


def dynamicValBuilder(colMapper, col, consRule):
    # print(colMapper,col,consRule)
    # dict_consRule=json.loads(consRule)
    # if  dict_consRule["operationType"] == 'split':
    #     if colMapper[dict_consRule['DataSource']] is None:
    #         return None
    #     return str(colMapper[dict_consRule['DataSource']]).split(dict_consRule['delimeter'])[int(dict_consRule['NthPart'])]
    # elif dict_consRule["operationType"] == 'slice':
    #     if colMapper[dict_consRule['DataSource']] is None:
    #         return None
    #     return str(colMapper[dict_consRule['DataSource']])[int(dict_consRule['startIndex'])-1:int(dict_consRule['endindex'])]
    # elif dict_consRule["operationType"] == 'before':
    #     if colMapper[dict_consRule['DataSource']] is None:
    #         return None
    #     return str(colMapper[dict_consRule['DataSource']]).split(dict_consRule['delimiter'])[0][-int(dict_consRule['count']):]
    # elif dict_consRule["operationType"] == 'after':
    #     if colMapper[dict_consRule['DataSource']] is None:
    #         return None
    #     return str(colMapper[dict_consRule['DataSource']]).split(dict_consRule['delimiter'])[1][int(dict_consRule['count']):]
    # elif dict_consRule["operationType"] == 'concatenate':
    #     if colMapper[dict_consRule['DataSource']] or colMapper[dict_consRule['DataSource1']] is None:
    #         return None
    #     return str(colMapper[dict_consRule['DataSource']]) + str(colMapper[dict_consRule['DataSource1']])

    return colMapper.get(col if col.lower() != 'mcc' else 'mcc', None)


# test and optimze
async def ruleEvaluation(column, acchannel, rowOperator, rowValue, rowAP, colMapper, rowPrev, logger, consRule):
    # -----Change  ----Ratio functionality , Aggregate fns
    # logger.addLog(column)
    # """
    # Function for rule evaluation based on different column conditions and operators.
    #
    # Parameters:
    # - column: the column on which the rule is being evaluated
    # - rowOperator: the operator used in the evaluation
    # - rowValue: the value being compared in the evaluation
    # - rowAP: the action to take based on the evaluation result
    # - colMapper: a dictionary mapping column names to their values
    #
    # Returns:
    # - 0 if the evaluation result is false
    # - 2 if the evaluation result is true and action is 'prevent'
    # - 5 if an exception occurs during evaluation
    # """
    logger.addLog(column)
    SenderAccount = colMapper['remitteraccount']  # v
    channel = colMapper['channel']
    Time = colMapper['txndatetime']  # v
    Amount = colMapper['txnamount']  # v
    # print(consRule,'Printing ConsRule')
    # print(rowOperator, rowValue, rowAP)
    try:
        if 'limit' not in column:
            value = dynamicValBuilder(colMapper, column, consRule)
        else:
            value = ''
        RiskCategory = None
        if 'time' in column:
            if rowOperator == 'in range':
                rowValue = re.sub(r'(\d{2}:\d{2})', r'"\1"', rowValue)
                t1 = pd.to_datetime(ast.literal_eval(rowValue)[0]).time()
                t2 = pd.to_datetime(ast.literal_eval(rowValue)[1]).time()
                if min(t1, t2) <= pd.to_datetime(value).time() <= max(t1, t2):
                    RiskCategory = True
                if min(t1, t2) <= pd.to_datetime(value).time() <= max(t1, t2) and rowAP == 'prevent':
                    return 2, {'condition': f"{value} {rowOperator} {rowValue}",
                               'decision': 'NOT ALLOWED'}, RiskCategory
                if min(t1, t2) <= pd.to_datetime(value).time() <= max(t1, t2) and rowAP == 'suspicious':
                    return 1, {'condition': f"{value} {rowOperator} {rowValue}",
                               'decision': 'SUSPICIOUS'}, RiskCategory
            elif rowOperator in ['<=', '>=', '<', '>']:
                rowValue = re.sub(r'(\d{2}:\d{2})', r'"\1"', rowValue)
                time_condition = eval(
                    f"pd.to_datetime(value).time() {rowOperator} pd.to_datetime(ast.literal_eval(rowValue)).time()")
                if time_condition:
                    RiskCategory = True
                if time_condition and rowAP == 'prevent':
                    return 2, {'condition': f"{value} {rowOperator} {rowValue}",
                               'decision': 'NOT ALLOWED'}, RiskCategory
                if time_condition and rowAP == 'suspicious':
                    return 1, {'condition': f"{value} {rowOperator} {rowValue}", 'decision': 'SUSPICIOUS'}, RiskCategory
        else:
            if 'amount' in column:
                value = str(value)
                if rowOperator == 'in':
                    val = [float(x.strip().lstrip('0')) if x.strip().lstrip('0') else 0 for x in
                           rowValue.replace('"', '').replace('[', '').replace(']', '').split(",")]
                    rowValue = str(val)
                    condition = eval(f"{value.strip().lstrip('0')} {rowOperator} {ast.literal_eval(rowValue)}")
                elif rowOperator == 'in range':
                    val = [float(x.strip().lstrip('0')) if x.strip().lstrip('0') else 0 for x in
                           rowValue.replace('"', '').replace('(', '').replace(')', '').split(",")]
                    rowValue = str(val)
                    fval = ast.literal_eval(rowValue)
                    condition = eval(f"{min(fval)} <= {value.strip().lstrip('0')} <= {max(fval)}")
                else:
                    rowValue = f"{rowValue.strip().lstrip('0')}"
                    value = f"{value.strip().lstrip('0')}"
                    condition = eval(f"{value} {rowOperator} {(rowValue)}")
            elif 'mcc' in column:
                if rowOperator == '==' or rowOperator == '!=':
                    rowValue = f"'{rowValue[:4]}'"
                    value = f"'{value}'"
                    condition = eval(f"{value} {rowOperator} {(rowValue)}")
                    # print(f"{value} {rowOperator} {(rowValue)}")
                elif rowOperator == 'in' or rowOperator == 'not in':
                    # print(rowValue,'checkmcc-----------')
                    rowValue = f"{eval(rowValue)}"
                    value = f"'{value}'"
                    condition = eval(f"{value} {rowOperator} {ast.literal_eval(rowValue)}")
            elif 'txnlocation' in column:
                flagCalDistance = 0
                if rowOperator == "==":
                    if re.match(lat_lon_pattern, value):
                        loc1 = eval(value)
                        flagCalDistance = 1
                    if re.match(lat_lon_pattern, rowValue):
                        loc2 = eval(rowValue)
                        flagCalDistance = 2
                    if flagCalDistance == 2:
                        condition = (calculate_distance(loc1, loc2)) <= 5000
                if rowOperator == "!=":
                    if re.match(lat_lon_pattern, value):
                        loc1 = eval(value)
                        flagCalDistance = 1
                    if re.match(lat_lon_pattern, rowValue):
                        loc2 = eval(rowValue)
                        flagCalDistance = 2
                    if flagCalDistance == 2:
                        condition = (calculate_distance(loc1, loc2)) > 5000
                if rowOperator == 'in':
                    if re.match(lat_lon_pattern, value):
                        loc1 = eval(value)
                        flagCalDistance = 1

                    locs = eval(rowValue)
                    condition = False
                    for loc in locs:
                        if (calculate_distance(loc1, eval(loc))) <= 5000:
                            condition = True
                            break
                if rowOperator == 'not in':
                    if re.match(lat_lon_pattern, value):
                        loc1 = eval(value)
                        flagCalDistance = 1

                    locs = eval(rowValue)
                    conditionInflag = False
                    for loc in locs:
                        if (calculate_distance(loc1, eval(loc))) < 5000:
                            conditionInflag = True
                    condition = not conditionInflag

                if flagCalDistance in [0, 1]:
                    rowValue = f"'{rowValue}'"
                    value = f"'{value}'"
                    # print(rowValue,value)
                    if rowOperator == 'contains':
                        condition = eval(f"{rowValue} in {value}")
                    else:
                        condition = eval(f"{value} {rowOperator} {(rowValue)}")




            elif 'currency' in column:
                if value in rowValue:
                    if rowOperator not in ['!=', 'not in']:
                        condition = True
                    else:
                        condition = False
                else:
                    if rowOperator in ['!=', 'not in']:
                        condition = True
                    else:
                        condition = False

            elif 'balance' in column:
                capCheck = await balanceCap(float(colMapper['currentbalance']), float(Amount), rowValue)  # v

                if capCheck:
                    condition = True
                else:
                    condition = False


            elif 'limit' in column:
                val = ast.literal_eval(rowValue)

                if val[0] == 0:
                    val = (np.inf, val[1])
                if val[1] == 0:
                    val = (val[0], np.inf)
                if 'daily' in column:
                    limits = await prevCheck(0, rowPrev, acchannel, logger)
                    # print(limits, "llllllllllll")

                    # print(val,type(val),type(val[0]),type(val[1]))
                    # print(limits, type(limits),type(limits[0]),type(limits[1]))
                    if ((limits[0] + 1 > val[0]) or ((limits[1] + float(Amount)) > val[1])):
                        RiskCategory = True
                    if ((limits[0] + 1 > val[0]) or ((limits[1] + float(Amount)) > val[1])) and rowAP == 'prevent':
                        return 2, {'condition': f"DAILY LIMITS", 'decision': 'NOT ALLOWED'}, RiskCategory
                    if ((limits[0] + 1 > val[0]) or ((limits[1] + float(Amount)) > val[1])) and rowAP == 'suspicious':
                        return 1, {'condition': f"DAILY LIMITS", 'decision': 'SUSPICIOUS'}, RiskCategory


                elif 'weekly' in column:
                    limits = await prevCheck(6, rowPrev, acchannel, logger)
                    if ((limits[0] + 1 > val[0]) or ((limits[1] + float(Amount)) > val[1])):
                        RiskCategory = True

                    if ((limits[0] + 1 > val[0]) or ((limits[1] + float(Amount)) > val[1])) and rowAP == 'prevent':
                        return 2, {'condition': f"WEEKLY LIMITS", 'decision': 'NOT ALLOWED'}, RiskCategory
                    if ((limits[0] + 1 > val[0]) or ((limits[1] + float(Amount)) > val[1])) and rowAP == 'suspicious':
                        return 1, {'condition': f"WEEKLY LIMITS", 'decision': 'SUSPICIOUS'}, RiskCategory
                elif 'monthly' in column:
                    limits = await prevCheck(29, rowPrev, acchannel, logger)
                    if ((limits[0] + 1 > val[0]) or ((limits[1] + float(Amount)) > val[1])):
                        RiskCategory = True

                    if ((limits[0] + 1 > val[0]) or ((limits[1] + float(Amount)) > val[1])) and rowAP == 'prevent':
                        return 2, {'condition': f"MONTHLY LIMITS", 'decision': 'NOT ALLOWED'}, RiskCategory
                    if ((limits[0] + 1 > val[0]) or ((limits[1] + float(Amount)) > val[1])) and rowAP == 'suspicious':
                        return 1, {'condition': f"MONTHLY LIMITS", 'decision': 'SUSPICIOUS'}, RiskCategory
                condition = False

            elif column not in ['mcc', 'txnamount'] and rowOperator == 'in':
                # rowValue = re.sub(r'"(\d+)"', r'\1', rowValue)
                # value = re.sub(r'"(\d+)"', r'\1', value)
                value = f"'{value}'"
                # print(value,ast.literal_eval(rowValue))
                condition = eval(f"{value} {rowOperator} {ast.literal_eval(rowValue)}")
            else:
                rowValue = f"'{rowValue}'"
                value = f"'{value}'"
                # print(rowValue,value)
                if rowOperator == 'contains':
                    condition = eval(f"{rowValue} in {value}")
                else:
                    condition = eval(f"{value} {rowOperator} {(rowValue)}")
            if condition is None:
                return 5, {'condition': f"{value} {rowOperator} {rowValue}", 'decision': 'Could not apply'}, False
            if condition:
                RiskCategory = True
            if (condition and rowAP == 'prevent'):
                return 2, {'condition': f"{value} {rowOperator} {rowValue}", 'decision': 'NOT ALLOWED'}, RiskCategory
            if condition and rowAP == 'suspicious':
                return 1, {'condition': f"{value} {rowOperator} {rowValue}", 'decision': 'SUSPICIOUS'}, RiskCategory
    except Exception as e:
        logger.addLog(f"Exception: {str(e)}\nTraceback: {traceback.format_exc()}")
        return await returnResponse('', '100', "Error in applying Rule", (5, None), 0, logger, '')

    return 0, {'condition': f"{value} {rowOperator} {rowValue}", 'decision': 'ALLOWED'}, RiskCategory


def calculate_distance(coord1, coord2):
    if coord1 is None or coord2 is None:
        return 0
    lat1, lon1 = coord1[0], coord1[1]
    lat2, lon2 = coord2[0], coord2[1]
    radius = 6371e3  # Earth radius in meters
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (math.sin(dlat / 2) ** 2 +
         math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) *
         (math.sin(dlon / 2) ** 2))
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return radius * c  # Distance in meters


# test and optimze
async def frequencyCheck(countData) -> int:
    # """
    # A function to check the frequency of transactions for a specific account, channel, and date.
    #
    # Parameters:
    # - tdf (DataFrame): The data frame containing the transaction information.
    # - accno (str): The account number to check frequency for.
    # - channel (str): The channel to check frequency for.
    # - currdate (datetime): The current date for frequency comparison.
    #
    # Returns:
    # - int: The count of rows that match the frequency criteria.
    # """

    # Ensure 'txnDateTime' column is in datetime format
    if countData == [] or countData[0] is None or countData[0][2] is None:
        return 0
    print(countData)
    if countData[0][4] is None:
        return 0
    return 0#eval(countData[0][4])[0]


# test and optimze fix if else condition
async def velocityCheck(PreviousData, currDetails, diff, chdiff, logger, CheckType=None):
    if CheckType is None:
        CheckType = 'velocity'

    # add transaction type criteria
    try:
        times = []
        chtimes = []
        for i in PreviousData:
            for j in range(4, 9):
                if i[j] is not None:
                    i[j] = i[j].split('-|-')
                    if i[1] == str(currDetails['channel']):
                        chtimes.append(i[j][0])
                    if i[j] is not None:
                        times.append(i[j][0])
        if times == []:
            return 0
        if chtimes == []:
            return 0
        txn_datetime = np.datetime64(currDetails['txndatetime'])  # v
        chtimes_datetime = np.datetime64(chtimes[0])
        times_sorted = np.sort(np.array([np.datetime64(t) for t in times]))
        result = 2 if (
                (np.abs(txn_datetime - chtimes_datetime).astype('timedelta64[s]') <= np.timedelta64(diff, 's')) or
                (np.abs(txn_datetime - times_sorted[-1]).astype('timedelta64[s]') <= np.timedelta64(diff,
                                                                                                    's'))) else \
            1 if ((np.abs(txn_datetime - chtimes_datetime).astype('timedelta64[s]') <= np.timedelta64(chdiff, 's')) or
                  (np.abs(txn_datetime - times_sorted[-1]).astype('timedelta64[s]') <= np.timedelta64(chdiff,
                                                                                                      's'))) else 0
        return result
    except Exception as e:
        logger.addLog(f"Exception: {str(e)}\nTraceback: {traceback.format_exc()}")
        return await returnResponse('', '100', "Error in Checking Velocity", (5, None), 0, logger, '')

def QueryBuild(query_dict, data):


    table = query_dict["table"]
    where = query_dict.get("where", [])
    time_col = query_dict.get("time_col")

    aggregate = query_dict.get("aggregate", "count")
    count_distinct = query_dict.get("count_distinct", False)
    distinct_col = query_dict.get("distinct_col")

    args = []

    if aggregate == "count":
        if count_distinct:
            select_part = f"DISTINCT {distinct_col}"
        else:
            select_part = "COUNT(*)"

    elif aggregate == "sum":
        select_part = f"SUM({query_dict['sum_col']})"

    elif aggregate == "max":
        select_part = f"MAX({query_dict['max_col']})"

    elif aggregate == "min":
        select_part = f"MIN({query_dict['min_col']})"

    elif aggregate == "avg":
        select_part = f"AVG({query_dict['avg_col']})"

    else:
        raise ValueError(f"Unsupported aggregate: {aggregate}")

    conditions = []

    for col in where:

        if col not in EncryptedCols:
            val = data[col]
        else:
            val = encryptData(data[col])

        conditions.append(f"{col} = ?")
        args.append(val)


    if time_col:
        conditions.append(f"{time_col} BETWEEN ? AND ?")

        args.append(query_dict["start_time"])
        args.append(query_dict["end_time"])



    where_clause = " AND ".join(conditions)

    query = f"""
        SELECT {select_part}
        FROM {table}
        WHERE {where_clause}
    """


    if aggregate == "count" and count_distinct:

        query = f"""
            SELECT COUNT(1)
            FROM (
                {query}
            ) 
        """
    # print(args)
    return query.strip(), tuple(args)

def getFromConfig(activityParam):
    FRMSConfig.get('ActivityThreshes').get('activityParam')
    return FRMSConfig.get('ActivityThreshes').get('activityParam')


def verifyActivityfromTxns(data, ActivityThreshes):
    reasonList = []
    for activityparam in ActivityThreshes:

        print("activityparam", activityparam)

        queryDict = getFromConfig(activityparam[0])
        if queryDict is None:
            print(activityparam[0],'not found in config')
            continue
        SuspiciousCount = activityparam[1]
        BlockCount = activityparam[2]

        lookback = (lambda x: (int(x[0]), x[1]))(re.fullmatch(r'(\d+)([a-zA-Z]+)', activityparam[3].replace(' ', '')).groups())

        lookback = int(lookback[0]) * (1 if lookback[1] == 's' else 60 if lookback[1] == 'm' else 3600)
        queryDict['end_time'] = str(np.datetime64(data['txndatetime'])).replace('T', ' ')
        queryDict['start_time'] = str(np.datetime64(data['txndatetime']) - np.timedelta64(lookback, 's')).replace('T',
                                                                                                                  ' ')
        for k, v in queryDict["ApplyWhen"].items():
            if data[k] != v:
                return 4, activityparam[0]

        # client = client_pool.get_client()
        query, args = QueryBuild(queryDict, data)
        client = client_pool.get_client()
        count = list(client.sql(query, query_args=args))[0][0] or 0

        if count > BlockCount:
            return 2, activityparam[0]
        elif count > SuspiciousCount:
            reasonList.append(activityparam[0])

    return 0, 'Allowed'

def getFromConfig(activityParam):
    return FRMSConfig.get('ActivityThreshes').get(activityParam)
# test and optimze
async def geo_impossibility(DataGeo, currDetails, gpval, logger):
    # print(DataGeo)
    DataGeo = [i for i in DataGeo if i[2] == 'DEBIT']

    try:
        timeslocs = []
        for i in DataGeo:
            for j in range(4, 9):
                if i[j] is not None:
                    i[j] = i[j].split('-|-')
                    timeslocs.append([i[j][0], i[j][1]])

        if timeslocs == []:
            return 0
        timeslocs.sort(key=lambda x: x[0], reverse=True)
        lastTxn = timeslocs[0]
        if timeslocs[0] == None:
            return 0
        if lastTxn[1] in [None, 'Location', '0.0000,0.0000']:
            return 4

        lat_lon_pattern = r"^\(?-?(90(\.0+)?|[1-8]?\d(\.\d+)?),\s*-?(180(\.0+)?|1[0-7]\d(\.\d+)?|\d{1,2}(\.\d+)?)\)?$"
        pin_code_pattern = r"^\d{6}$"  # Indian PIN Code
        if re.match(lat_lon_pattern, lastTxn[1]):
            loc1 = eval(lastTxn[1])
        elif re.match(pin_code_pattern, lastTxn[1]):
            pinloc = (19.0760, 72.8777)  # nomi.query_postal_code(lastTxn[1])
            loc1 = (pinloc[0], pinloc[1])
        else:
            loc1 = 4
        if re.match(lat_lon_pattern, currDetails['txnlocation']):  # v
            loc2 = eval(currDetails['txnlocation'])  # v
        elif re.match(pin_code_pattern, currDetails['txnlocation']):  # v
            pinloc = (19.0760, 72.8777)  # nomi.query_postal_code(currDetails['txnLocation'])
            loc2 = (pinloc[0], pinloc[1])
        else:
            loc2 = 4
        if loc1 == 4 or loc2 == 4:
            logger.addLog('Invalid Location DATA')
            return 4
        ld = calculate_distance(loc1, loc2)  # Now
        td = np.abs(
            np.diff(np.array([currDetails['txndatetime'], lastTxn[0]], dtype=np.datetime64)).astype(  # v
                'timedelta64[s]')).astype('int')
        # Avoid division by zero and NaN values
        if td == 0 or math.isnan(ld):
            return 2  # Assuming if there's no time difference, travel is impossible
        speed = ld / td  # Calculate speed
        # Determine travel possibility based on speed
        if speed <= 25:  # road travel
            return 0
        elif speed < 150:  # fast trains/cars/planes
            return 1  # mid
        else:  # impossible
            return 2  # high
    except Exception as e:
        logger.addLog(f"Exception: {str(e)}\nTraceback: {traceback.format_exc()}")
        return await returnResponse('', '100', "Error in Geo Possibility", (5, None), 0, logger, '')


def closestMode(li, amt):
    # """
    # Find the closest value in the list 'li' to the given amount 'amt' and return it.
    #
    # Parameters:
    # li (list): A list of numbers.
    # amt (int): An integer representing the target amount.
    #
    # Returns:
    # int: The value in the list that is closest to the target amount.
    # """
    s = np.abs(np.array(li) - amt)
    min_index = np.argmin(s)
    return li[min_index]


# optimized
def calculate_fraud_score(deviations):
    # """
    # Calculate a fraud score based on deviations and their corresponding weights.
    #
    # Parameters:
    # - deviations (dict): A dictionary containing deviation types as keys and their values.
    #
    # Returns:
    # - float: The calculated fraud score.
    # """

    # define weights for different types of deviations
    weights = FRMSConfig['weights']

    # Validate deviations input
    if not isinstance(deviations, dict):
        raise ValueError("Deviations must be a dictionary.")

    # Calculate the fraud score using a generator expression for efficiency
    fraud_score = sum(deviations.get(key, 0) * weight for key, weight in weights.items())

    return fraud_score


def _deviation_amt(row, Amt):
    ##print(row)
    if row == []:
        return 10
    row = (row[0])

    def calculate_deviations(datarow, amt):
        # """
        # Calculate deviations based on different statistical measures and return a fraud score.
        # """
        try:
            aDevMean = ((amt - datarow[3]) / datarow[3])
            mode_amt_list = ast.literal_eval(datarow[5])
            closest_mode = closestMode(mode_amt_list, amt)
            aDevMode = ((amt - closest_mode) / closest_mode)
            aDevMedian = ((amt - datarow[4]) / datarow[4])
            devFromMax = ((amt - datarow[2]) / datarow[2])
            return calculate_fraud_score({
                'Deviation from Mean': aDevMean,
                'Deviation from Closest Mode': aDevMode,
                'Deviation from Median': aDevMedian,
                'Deviation from Maximum': devFromMax
            })
        except:
            return 10

    return calculate_deviations(row, Amt)


def _deviation_time(datarow, h):
    try:
        row = datarow[0]
        vals = row[6:30]
        # print(vals)
        if datarow[0] != 0:
            total_count = sum(vals)
            if total_count != 0:
                # Calculate occurrence scores as percentages of total count
                occurrence_scores = np.array(vals) / total_count
                scaled_scores = (occurrence_scores - np.min(occurrence_scores)) / (
                        np.max(occurrence_scores) - np.min(occurrence_scores)) * 100

                # Return scaled score for the given hour with adjustment
                return scaled_scores[h] + 30

    # Default value if no matching row or conditions fail

    except Exception:
        # Handle any errors and returndefault deviation score
        return 35
    return 35


# test and optimze fix
async def beneficiaryPossibility(addr, distance):
    try:
        # print(addr)
        senAdd = addr[0][0]
        benAdd = addr[1][0]
        if senAdd is None:
            return 0
        if benAdd is None:
            return 0
        if senAdd == benAdd:
            # Early return if addresses are the same
            return 0

        # Compile regex for efficiency
        zip_code_pattern = re.compile(r'\b\d{3}[-\s]?\d{3}\b')

        # Extract zip codes using regex
        zip_codeSen = zip_code_pattern.search(senAdd)
        zip_codeBen = zip_code_pattern.search(benAdd)

        if not zip_codeSen or not zip_codeBen:
            # Return 0 if either zip code is missing
            return 0

        # Clean and normalize zip codes
        zip_codeSen = zip_codeSen.group().replace(' ', '').replace('-', '')
        zip_codeBen = zip_codeBen.group().replace(' ', '').replace('-', '')

        # Query the postal codes to get location
        locationSen = (19.0760, 72.8777)  # nomi.query_postal_code(zip_codeSen)
        locationBen = (19.0760, 72.8777)  # nomi.query_postal_code(zip_codeBen)

        # If either location is not found, return 0
        # if locationSen.empty or locationBen.empty:
        #     return 0

        # Calculate the distance between sender and beneficiary locations
        dist = calculate_distance(locationSen, locationBen) / 1000  # Convert to kilometers

        # Check if the distance exceeds the threshold
        if dist <= distance:
            return 0
    except:
        return 0
    return 1


# implement asap
def deviceChange():
    pass


# # test and optimze and fix and remove if unnecessary
# async def igniteOperation(query, queryArgs):
#     client = client_pool.get_client()
#     # print(query)
#     # print(queryArgs)
#     # print(query,queryArgs)
#     try:
#         return list(client.sql(query, query_args=queryArgs))
#     except:
#         pass


def makeCase_IVR(url, params):
    try:
        response = requests.post(url, json=params)
    except Exception as e:
        print(f"An error occurred: {e}")


# test and optimze fix error, unit test
async def returnResponse(data, rId, RDesc, tRespAction, score, logger, valT0='', registerCase=0):
    # print("data", data)
    tRespAction = list(tRespAction)
    tRespAction[1] = tRespAction[1] if tRespAction[1] != 'None' else None

    data['txnamount'] = float(str(data['txnamount']).strip().lstrip('0'))
    score = float(np.round(score, 2))

    try:
        RDesc = json.dumps(RDesc).replace("'", '')
    except:
        pass
    logger.addLog(RDesc)

    try:
        RCIF = encryptData(data["customerid"])
        status = 'NOT ALLOWED' if tRespAction[0] == 2 or tRespAction[0] == 7 else 'SUSPICIOUS' if tRespAction[
                                                                                                      0] == 1 else 'ALLOWED'
        if tRespAction[0] == 5:
            status = 'NOT PROCESSED'
        uniqueid = f"{int(time.time())}-{random.randint(1000, 9999)}-{random.randint(1000, 9999)}"
        payload = {
            "obj": f"eFRMSTransactions_{data.get('clientid')}",
            "rowvals": [
                uniqueid,
                data.get('clientid')
                , data.get('agentId')
                , data.get('txnreferencenumber')
                , encryptData(data.get('customerid'))
                , encryptData(data.get('mobileno'))
                , encryptData(data.get('walletid'))
                , data.get('wallettype')
                , encryptData(data.get('subwalletid'))
                , data.get('subwallettype')
                , encryptData(data.get('remittercardnumber'))
                , data.get('corporateid')[:10] if data.get('corporateid') else None
                , data.get('corporateprogramid')
                , data.get('cardsequenceno')
                , data.get('isreversal')
                , data.get('txndatetime')
                , data.get('txnamount')
                , data.get('channel')
                , data.get('mcc')
                , data.get('txnmode')
                , data.get('transactiontype')
                , data.get('txnlocation')
                , data.get('txncurrencycode')
                , encryptData(data.get('remittername'))
                , encryptData(data.get('remitteraccount'))
                , encryptData(data.get('remitterifsc'))
                , data.get('remittercardtype')
                , data.get('remittercardnetwork')
                , encryptData(data.get('remitterchannelspecificdata'))
                , encryptData(data.get('beneficiarychannelspecificdata'))
                , data.get('currentbalance')
                , data.get('acquiringinstitutioncountrycode')
                , data.get('forwardinginstitutioncountrycode')
                , data.get('acquiringinstitutionidentificationcode')
                , encryptData(data.get('beneficiaryname'))
                , encryptData(data.get('beneficiaryaccount'))
                , encryptData(data.get('beneficiaryifsc'))
                , data.get('servicerestrictioncode')
                , data.get('cardacceptorterminalidentification')
                , data.get('cardacceptoridentificationcode')
                , data.get('cardacceptornamelocation')
                , encryptData(data.get('deviceid'))
                , encryptData(data.get('deviceip'))
                , data.get('deviceos')
                , data.get('txnbranch')
                , data.get('txnsourceoffunds')
                , data.get('pointofserviceconditioncode')
                , data.get('makerid')
                , data.get('checkerid')
                , data.get('txndesc')
                , score
                , rId
                , RDesc
                , tRespAction[0]
                , status
                , tRespAction[1]
                , data.get('reservedfield1')
                , data.get('reservedfield2')
                , data.get('reservedfield3')

            ],

            "Ckeycols": ['uniqueid', 'clientid', 'agentId', 'txnReferenceNumber', 'customerId', 'mobileno', 'WalletID',
                         'walletType', 'subWalletID', 'subWalletType', 'remitterCardNumber', 'corporateId',
                         'corporateProgramId', 'cardSequenceNo', 'isReversal', 'txnDateTime', 'txnAmount', 'channel',
                         'mcc', 'txnMode', 'transactionType', 'txnLocation', 'txnCurrencyCode', 'remitterName',
                         'remitterAccount', 'remitterIFSC', 'remitterCardType', 'remitterCardNetwork',
                         'RemitterchannelSpecificData', 'beneficiaryChannelSpecificData', 'currentBalance',
                         'acquiringInstitutionCountryCode', 'forwardingInstitutionCountryCode',
                         'acquiringInstitutionIdentificationCode', 'beneficiaryName', 'beneficiaryAccount',
                         'beneficiaryIFSC', 'serviceRestrictionCode', 'cardAcceptorTerminalIdentification',
                         'cardAcceptorIdentificationCode', 'cardAcceptorNameLocation', 'deviceID', 'deviceIP',
                         'deviceOS', 'txnBranch', 'txnSourceOfFunds', 'pointOfServiceConditionCode', 'MakerID',
                         'CheckerID', 'TxnDesc', 'SafetyScore', 'DeclineRuleID', 'RuleRejectDescription',
                         'FrmsResposeCode', 'Status', 'RiskCategory', 'ReservedField1', 'ReservedField2',
                         'ReservedField3'],
            "wherevals": None,  # Ensure wherevals contain native Python types
            "wherecols": None,
            "operation": "insert"
        }

        url = FRMSConfig['DataRelayerURL']
        if tRespAction[1] in ['high','medium','low']:
            registerCase = 1
        try:
            requests.post(url, json={"val": json.dumps(payload, default=bytes_serializer)},
                          headers={'Content-Type': 'application/json'})
        except Exception as e:
            logger.addLog(f"DataRelay Failed: {e}")
            logger.addLog((payload))
        upStatus = 0
        # print(valT0)
        if valT0 is not None and valT0 != [] and valT0 != '':
            if status in ['SUSPICIOUS', 'ALLOWED']:
                for i in valT0:
                    # print('---------------', i)
                    if str(i[1]) == str(data['channel']) and str(i[2]) == str(data['transactiontype']) and str(i[3]) == str(data['paymentmode']):  # v
                        upStatus = 1
                        # print('here--->')
                        if data['txnamount'] > 0:  # v
                            if i[4] == "" or i[4] == None:
                                strUpValue = f"(1,{data['txnamount']})"  # v
                            else:
                                CAt0 = eval(i[4])
                                strUpValue = f"({CAt0[0] + 1},{CAt0[1] + float(data['txnamount'])})"  # v
                            payload = {
                                "obj": f"prevHistoryTable_{'E' if ord(data.get('customerid')[-1]) % 2 == 0 else 'O'}_{data.get('clientid')}",
                                "rowvals": [strUpValue],
                                "Ckeycols": ['T0'],
                                "wherevals": [RCIF, data['channel'], data['transactiontype'],data['paymentmode']],  # v
                                # Ensure wherevals contain native Python types
                                "wherecols": ['CIF', 'channel', 'TransactionType','paymentmode'],
                                "operation": "update"
                            }
                            url = FRMSConfig['DataRelayerURL']

                            try:
                                requests.post(url, json={"val": json.dumps(payload, default=bytes_serializer)},
                                              headers={'Content-Type': 'application/json'})
                            except Exception as e:
                                logger.addLog(f"DataRelay Failed: {e}")
                                logger.addLog((payload))
                                # print(v, 'VVVVVVVVVVVVVVVVVVVV')

                            prevs = i[-5:]
                        # FORMAT(txnDateTime, 'yyyy-MM-dd HH:mm:ss') + '-|-' +
                        # COALESCE(loc, '') + '-|-' + COALESCE(beneficiary, '') + '-|-' +
                        # COALESCE(beneficiary_ifsc, '') + '-|-' + COALESCE(currency, '') + '-|-' +
                        # COALESCE(deviceID, '') + '-|-' + COALESCE(mcc, '') + '-|-' +
                        # CAST(ISNULL(Amt, 0)
                        # AS
                        # VARCHAR)
                        p1str = f'''{data['txndatetime'].replace('T', ' ')}-|-{data['txnlocation']}-|-{data['beneficiaryaccount']}-|-{data['beneficiaryifsc']}-|-{data['beneficiarychannelspecificdata']}-|-{data['txncurrencycode']}-|-{data['deviceid']}-|-{data['mcc']}-|-{data['txnamount']}'''  # v

                        payload = {
                            "obj": f"prevHistoryTable_{'E' if ord(data.get('customerid')[-1]) % 2 == 0 else 'O'}_{data.get('clientid')}",
                            "rowvals": [p1str, prevs[0], prevs[1], prevs[2], prevs[3]],
                            "Ckeycols": ['p1', 'p2', 'p3', 'p4', 'p5'],
                            "wherevals": [RCIF, data['channel'], data['transactiontype'],data['paymentmode']],  # v
                            # Ensure wherevals contain native Python types
                            "wherecols": ['CIF', 'channel', 'TransactionType','paymentmode'],
                            "operation": "update"
                        }

                        url = FRMSConfig['DataRelayerURL']

                        try:
                            requests.post(url, json={"val": json.dumps(payload, default=bytes_serializer)},
                                          headers={'Content-Type': 'application/json'})
                        except Exception as e:
                            logger.addLog(f"DataRelay Failed: {e}")
                            logger.addLog((payload))

                        # if for only devs
        if upStatus == 0:
            if status in ['SUSPICIOUS', 'ALLOWED'] and data['txnamount'] > 0:  # v
                p1str = f'''{data['txndatetime'].replace('T', ' ')}-|-{data['txnlocation']}-|-{data['beneficiaryaccount']}-|-{data['beneficiaryifsc']}-|-{data['beneficiarychannelspecificdata']}-|-{data['txncurrencycode']}-|-{data['deviceid']}-|-{data['mcc']}-|-{data['txnamount']}'''  # v

                client_id = data.get("clientid")

                channel = data['channel']
                txn_amount = data.get("txnamount")  # v
                t0 = f"(1, {txn_amount})"
                p1 = p1str
                payload = {
                    "obj": f"prevHistoryTable_{'E' if ord(data.get('customerid')[-1]) % 2 == 0 else 'O'}_{client_id}",
                    "rowvals": [RCIF, channel, data['transactiontype'],data['paymentmode'], t0, p1, data['clientid']],  # v
                    "Ckeycols": ['CIF', 'channel', 'transactionType','paymentmode', 't0', 'p1', 'bankid'],
                    "wherevals": None,
                    # Ensure wherevals contain native Python types
                    "wherecols": None,
                    "operation": "insert"
                }

                url = FRMSConfig['DataRelayerURL']

                try:
                    requests.post(url, json={"val": json.dumps(payload, default=bytes_serializer)},
                                  headers={'Content-Type': 'application/json'})
                except Exception as e:
                    logger.addLog(f"DataRelay Failed: {e}")
                    logger.addLog((payload))
            elif status in ['SUSPICIOUS', 'ALLOWED']:
                p1str = f'''{data['txndatetime'].replace('T', ' ')}-|-{data['txnlocation']}-|-{data['beneficiaryaccount']}-|-{data['beneficiaryifsc']}-|-{data['beneficiarychannelspecificdata']}-|-{data['txncurrencycode']}-|-{data['deviceid']}-|-{data['mcc']}-|-{data['txnamount']}'''  # v

                payload = {
                    "obj": f"prevHistoryTable_{'E' if ord(data.get('customerid')[-1]) % 2 == 0 else 'O'}_{data.get('clientid')}",
                    "rowvals": [RCIF,
                                data['channel'], data['transactiontype'],data['paymentmode'],  # v
                                "(0,0)",
                                p1str, data['clientid']],
                    "Ckeycols": ['CIF', 'channel', 'transactionType','paymentmode', 't0', 'p1', 'bankid'],
                    "wherevals": None,
                    # Ensure wherevals contain native Python types
                    "wherecols": None,
                    "operation": "insert"
                }

                url = FRMSConfig['DataRelayerURL']

                try:
                    requests.post(url, json={"val": json.dumps(payload, default=bytes_serializer)},
                                  headers={'Content-Type': 'application/json'})
                except Exception as e:
                    logger.addLog(f"DataRelay Failed: {e}")
                    logger.addLog((payload))

        di_txn = {
            'recieverName': 'SELF' if data['beneficiaryname'] is None or data['beneficiaryname'] == '' else data[
                'beneficiaryname'],  # v
            'amount': data['txnamount'],  # v
            'status': status
        }
        # print(status, rId, 'CHECK HERE')
        if registerCase:
            #registerOn = FRMSConfig['registerCase']
            RegCaseurl = FRMSConfig['AUTO_CASE']
            # params = {
                # 'IVR_url': FRMSConfig['IVR_URL'],
                # "data": data,
                # "di_txn": json.dumps(di_txn),
            # }
            
            
            params = {
                'IVR_url': FRMSConfig['IVR_URL'],
                "data": data,
                "di_txn": json.dumps(di_txn),
                "status": str(status),
                "DeclineRuleId": str(rId),
                "Score": str(score),
                "RuleRejectDescription": RDesc,
                "txntype": 'C'
            }
         
            if 1:
                executor = ThreadPoolExecutor(max_workers=1)
                executor.submit(makeCase_IVR, RegCaseurl, params)
            logger.addLog('SENT FOR CASE REGISTRATION')
    except Exception as e:
        logger.addLog(f"Exception: {str(e)}\nTraceback: {traceback.format_exc()}")
        logger.addLog('IGNITE DB OPERATIONS FAILED')
    logger.addLog(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')} --END--")
    logger.pushLog()
    return {'ReferenceNumber': data['txnreferencenumber'],  # v
            'SequenceNumber': data['customerid'],  # v
            'customerId': data['remitteraccount'] if data['remitteraccount'] not in [None, ''] else data[  # v
                'remittercardnumber'],  # v
            'SafetyScore': score,
            'RuleID': rId,
            'RuleRejectDescription': str(RDesc),
            'FRMSResposeCode': 'EF0' + str(tRespAction[0]),
            'FRMSAction': status}

    # except Exception as e:
    #     print(traceback.format_exc())
    #     logger.addLog(f"Exception: {str(e)}\nTraceback: {traceback.format_exc()}")
    #     logger.addLog('IGNITE DB OPERATIONS FAILED')


app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all origins, adjust as needed
    allow_credentials=True,
    allow_methods=["*"],  # Allow all methods
    allow_headers=["*"],  # Allow all headers
)


# FORMAT(txnDateTime, 'yyyy-MM-dd HH:mm:ss') + '-|-' +
# COALESCE(loc, '') + '-|-' + COALESCE(beneficiary, '') + '-|-' +
# COALESCE(beneficiary_ifsc, '') + '-|-' + COALESCE(currency, '') + '-|-' +
# COALESCE(deviceID, '') + '-|-' + COALESCE(mcc, '') + '-|-' +
# CAST(ISNULL(Amt, 0)
# AS
# VARCHAR)
class TransactionRequest(BaseModel):
    encryptedTxnDetails: str
    encryptedSessionKey: str
    iv: str


async def force_allow_acc_block(data):
    # Blockedchannels,
    # Blockedmccs,
    # BlockedBeneficiaries,
    # ForceAllowFrom,
    # ForceAllowDuration
    # print(data, 'here')
    if data == [] or data is None:
        pass
    else:
        if len(data) >= 1:
            if data[0][3] is None or data[0][3] == '':
                return 2
            return 0


def processReversal(data, logger):
    pass


def staticDormancyCheck(
        row,
        curr_txn_datetime,
        channel,
        SuspectthresholdInDays=180,
        BlockthresholdInDays=365
):
    """
    Returns:
        2 -> Block
        1 -> Suspect
        0 -> Normal
    """

    curr_dt = np.datetime64(curr_txn_datetime)
    min_prev_dt = None

    for record in row:
        prev_txn_str = record[-5]
        if not prev_txn_str:
            continue
        prev_dt = np.datetime64(prev_txn_str.split('-|-')[0])
        if min_prev_dt is None or prev_dt < min_prev_dt:
            min_prev_dt = prev_dt

    if min_prev_dt is None:
        return 0

    dormancy_days = (curr_dt - min_prev_dt).astype('timedelta64[D]').astype(int)
    if dormancy_days >= BlockthresholdInDays:
        return 2
    elif dormancy_days >= SuspectthresholdInDays:
        return 1

    return 0


# migration and masterdata fetch,#IMP
async def scorer(data, logger):
    dtData = {}
    for k, v in data.items():
        dtData[k.lower()] = v
    data = dtData
    # data['subwalletid']=None #PAY10 REMOVE
    
    data['paymentmode'] = data['reservedfield1']
    categorization = 'None'
    data['country'] = 'India'
    data['beneficiarychannelspecificdata']= data.get('beneficiarychannelspecificdata')or 'None'
    data['subwalletid'] = data.get('subwalletid') or 'None'
    data['subwallettype'] = data.get('subwallettype') or 'None'
    data['wallettype'] = data.get('wallettype') or 'None'
    data['agentid'] = data.get('agentid') or 'None'
    data['customerid'] = data.get('customerid') or data.get('mobileno') or 'None'
    data['transactiontype'] = data.get('transactiontype') or data.get('txntype')
    # data['TxnAmount'] = str(data['txnAmount']) #v
    if data['isreversal'] is True:
        await updateTxn(data,logger)
        # -----Change -- based on status of updatetxn
        return {'ReferenceNumber': data['txnreferencenumber'],  # v
                'SequenceNumber': data['customerid'],  # v
                'customerId': data['customerid'],  # v
                'SafetyScore': 100,
                'RuleID': 00,
                'RuleRejectDescription': '',
                'FRMSResposeCode': 'EF0' + str(0),
                'FRMSAction': 'ALLOWED'}

    flag = "0"
    rId, RDesc, tRespAction, score = '', '', '', 100
    try:

        colMapper = data
        EO = 'E' if ord(data['customerid'][-1]) % 2 == 0 else 'O'  # v
        data['txnamount'] = (str(data['txnamount']).strip().lstrip('0'))  # v
        data['channel'] = int(data['channel'])
        # print(data)
        # -----Change -- channel mapper

        ruleDescs = []
        # add validations
        # if  (float(colMapper.get('txnamount')) < 0) or (  # v
                # not bool(
                    # re.match(r'^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}$', str(colMapper.get('txndatetime'))))):  # v
            # logger.addLog('Invalid Data')

            # return await returnResponse(data, '05', 'INVALID DETAILS', (5, None), 0, logger, '')
        ##bringDataFromIgnite(accno, channel, mcc, country, day_of_week, day_range, bankid, sen_ifsc, ben_ifsc):

        scoringData = await bringDataFromIgnite(
            data['customerid'],  # v
            data['subwallettype'], data['subwalletid'],  # v
            data['channel'],
            data['mcc'],
            data['country'],
            datetime.fromisoformat(data['txndatetime']).weekday(),  # v
            1 if datetime.fromisoformat(data['txndatetime']).day <= 10 else 2 if datetime.fromisoformat(  # v
                data['txndatetime']).day <= 20 else 3,  # v
            data['remitterifsc'], data['beneficiaryifsc'], data['clientid'], data['agentid'],  # v
            f'{data["beneficiaryaccount"]}{data["beneficiaryifsc"]}' if data["beneficiaryaccount"] is not None and data["beneficiaryifsc"]is not None else data['beneficiarychannelspecificdata'],data['txndatetime'], EO=EO  # v
        )
        logger.addLog('Fetching data from ignite -- Success')
        logger.addLog((scoringData))
        afterEvalSD = eval(str(scoringData))
        # print(afterEvalSD)
        # -----Change --remove hardcodes
        vDiff = 15
        chdiff = 30
        gpval = 25
        priority = {'low': 1, 'medium': 2, 'high': 3, 'None': 0}
        dormancy = staticDormancyCheck(copy.deepcopy(afterEvalSD[3]), data['txndatetime'], data['channel'])  # v
        if dormancy == 2:
            ruleDescs.append({'condition': f"Dormancy not safe", 'decision': 'NOT ALLOWED'})
            logger.addLog('Dormancy not safe')
            logger.addLog('--END--')
            categorization = 'high'
            return await returnResponse(data, '10', ruleDescs, (2, categorization), 0, logger, afterEvalSD[3])
        if dormancy == 1:
            ruleDescs.append({'condition': f"Dormancy check suspicious", 'decision': 'SUSPICIOUS'})
            categorization = categorization if priority[categorization] > priority.get('medium', 0) else 'medium'
            # logger.addLog((ruleDescs))
            # logger.addLog((ruleDescs))
            flagReason = ("1", '10')


        else:
            ruleDescs.append({'condition': f"Dormancy check done", 'decision': 'ALLOWED'})

        vel = await velocityCheck(copy.deepcopy(afterEvalSD[3]), data, vDiff, chdiff, logger)
        if data['txnlocation'] not in [None, '0.0000,0.0000', 'Location']:  # v
            geo = await geo_impossibility(copy.deepcopy(afterEvalSD[3]), data, gpval, logger)
        else:
            logger.addLog('location data Incorrect')
            ruleDescs.append({'condition': f"GeoPossibility", 'decision': 'Location Data Incorrect'})
            geo = 5
        if vel in [1, 2]:
            categorization = categorization if priority[categorization] > priority.get('high', 0) else 'high'
            ruleDescs.append({'condition': f"Velocity Check", 'decision': 'SUSPICIOUS'})

            # logger.addLog((ruleDescs))
            # logger.addLog((ruleDescs))
            flagReason = ("1", '101')

            # #logger.pushLog()
            #
            # return await returnResponse(data, '101', ruleDescs, 2, 0, logger)
        else:
            ruleDescs.append({'condition': f"Velocity Check", 'decision': 'ALLOWED'})
            logger.addLog('--Velocity Check Done--')
        if geo == 4:
            logger.addLog('=========Previous location data Incorrect==============')
            ruleDescs.append({'condition': f"GeoPossibility", 'decision': 'Previous Location Data Incorrect'})
        elif geo in [1, 2]:
            categorization = categorization if priority[categorization] > priority.get('high', 0) else 'high'
            ruleDescs.append({'condition': f"GeoPossibility", 'decision': 'SUSPICIOUS'})
            # logger.addLog((ruleDescs))
            flagReason = ("1", '102')
            # logger.addLog('--END--')
            # #logger.pushLog()
            # return await returnResponse(data, '102', ruleDescs, 2, 0, logger)
        else:
            ruleDescs.append({'condition': f"GeoPossibility", 'decision': 'ALLOWED'})
            logger.addLog('--Geo Possibility Check Done--')

        logger.addLog('--Static Rule Check Start--')
        rules_arr = np.array(afterEvalSD[0])  # dtype=object to handle mixed data types
        combination_id_col = 7
        combination_rank_col = 8
        combination_operator_col = 9
        # rules_arr=np.where(rules_arr == None, np.nan, rules_arr)
        # print(rules_arr)

        if rules_arr.size > 0:
            # Filter rows where all combination columns are NaN or 'null'
            is_subset = ((pd.isna(rules_arr[:, combination_id_col]) | (rules_arr[:, combination_id_col] == 'None')) &
                         (pd.isna(rules_arr[:, combination_rank_col]) | (
                                 rules_arr[:, combination_rank_col] == 'None')) &
                         (pd.isna(rules_arr[:, combination_operator_col]) | (
                                 rules_arr[:, combination_operator_col] == 'None')))

            subset_array = rules_arr[is_subset]
            # print(subset_array)
            # Collect unique columns for processing
            arr = subset_array[:, 2]
            # print(arr)
            logger.addLog('--Static Rule Check Start--')
            logger.addLog((arr))
            _, idx = np.unique(arr, return_index=True)
            # print(_, idx)
            unique_Cols = arr[np.sort(idx)]
            # print(unique_Cols)
            # Assuming 'column_name' is in column 2

            # Processing rule tasks
            for column in unique_Cols:
                column = column.lower()
                if 'limit' not in column:

                    if colMapper.get(column, None) is None:
                        continue
                subset_df1 = subset_array[subset_array[:, 2] == column]  # Filter rows for the current column

                for row in subset_df1:
                    # print('EVAL RULES')
                    # print(row)
                    res = await ruleEvaluation(
                        column,
                        row[1],  # 'channel'
                        row[3],  # 'operator'
                        row[4],  # 'value'
                        row[5],  # 'allowprevent'
                        colMapper,
                        copy.deepcopy(afterEvalSD[3]),
                        logger,
                        row[-1])
                    # Pass scoringData[4] as a list
                    # results.append({'condition': f"{value} {row['operator']} {row['value']}", 'decision': decision})
                    # print(res[1],7777)
                    ruleDescs.append(res[1])
                    logger.addLog((res[1]))
                    if res[2]:
                        categorization = categorization if priority[categorization] > priority.get(row[6], 0) else row[
                            6]

                    if res[0] == 2:
                        # print('reject')
                        logger.addLog(f'{rId} -- BLOCKED TRANSACTION')
                        logger.addLog('--END--')

                        return await returnResponse(data, row[0], ruleDescs, (2, categorization), 0, logger)
                    if res[0] == 1:
                        flag = "1"
                        rId = row[0]
                        logger.addLog(f'{rId} -- Marked SUSPICIOUS')

            logger.addLog('--Static Rules Check END--')

            logger.addLog('--Combination Rules Check START--')
            subsetComb = rules_arr[~(is_subset)].astype(str)
            # print(subsetComb)
            # Identify "heads": Rows where Combination_id is 'null' and Combination_rank is '0'
            head_ids = subsetComb[
                (subsetComb[:, combination_id_col] == 'null') & (
                        subsetComb[:, combination_rank_col] == '0')][
                :, 0]
            # Filter rows matching head IDs
            heads = subsetComb[np.isin(subsetComb[:, 0], head_ids)]
            combs = []
            for row in heads:
                combination = subsetComb[subsetComb[:, combination_id_col] == row[0]]  # Assuming 'id' is in column 0
                combs.append(np.vstack([row, combination]))
            # Operator mapper
            opMapper = {
                'AND': '&',
                'OR': '|',
                'allow': '0',
                'prevent': '2',
                'suspicious': '1',
                'watch': '3'
            }
            # Prepare  tasks
            for combination in combs:
                # print(combination)
                res = await evalCombination(combination, colMapper, opMapper, copy.deepcopy(afterEvalSD[3]), logger)
                ruleDescs.append(res[1])
                logger.addLog((res[1]))
                if res[2]:
                    categorization = categorization if priority[categorization] > priority.get(row[6], 0) else \
                    combination[-1][6]
                if res[0] == 2:
                    logger.addLog(f'{combination[0][0]} -- BLOCKED TRANSACTION')
                    logger.addLog('--END--')

                    return await returnResponse(data, combination[0][0], ruleDescs, (2, categorization), 0, logger)
                if res[0] == 1:
                    flag = "1"
                    logger.addLog(f'{combination[0][0]} -- Marked SUSPICIOUS')

        logger.addLog('--Combination Rules Check END--')

        abfaVal = await force_allow_acc_block(copy.deepcopy(afterEvalSD[-2]))
        logger.addLog(f'Force Allow or Block status --> {abfaVal}')
        if abfaVal == 0:
            ruleDescs.append({'condition': f"FORCE ALLOWED", 'decision': 'ALLOWED'})
            logger.addLog('FORCE ALLOWED')
            logger.addLog('--END--')

            return await returnResponse(data, '06', ruleDescs, (6, categorization), 100, logger, afterEvalSD[3])
        if abfaVal == 2:
            categorization = categorization if priority[categorization] > priority.get('high', 0) else 'low'
            ruleDescs.append({'condition': f"Account Block", 'decision': 'NOT ALLOWED'})
            logger.addLog('Account Block')
            logger.addLog('--END--')

            return await returnResponse(data, '07', ruleDescs, (7, categorization), 0, logger, afterEvalSD[3])
        # print(copy.deepcopy(afterEvalSD[3]))
        logger.addLog('Details not in Force Allow or Block')
        logger.addLog('--Frequency Check START--')
        # add Slope for frequency method to check for spike
        fre = await frequencyCheck(copy.deepcopy(afterEvalSD[3]))
        #
        if fre > 20:
            categorization = categorization if priority[categorization] > priority.get('low', 0) else 'low'
            ruleDescs.append({'condition': f"Frequency Check", 'decision': 'SUSPICIOUS'})
            # logger.addLog((ruleDescs))
            # logger.addLog((ruleDescs))
            flagReason = ("1", '103')
            # logger.addLog('--END--')
            # #logger.pushLog()
            #
            # return await returnResponse(data, '103', ruleDescs, 2, 0, logger)
        # txntime, BeneficiaryDetails, bankid, chnl

        ActivityMonitoring,ActivityParameter = verifyActivityfromTxns(data,[['M21_Check', 5, 10, '24 h'],['12M_Check',5,10,'24 h']])

        if ActivityMonitoring == 2:
            categorization = 'high'
            ruleDescs.append({'condition': f"ActivityMonitoring_{ActivityParameter}", 'decision': 'NOT ALLOWED'})
            logger.addLog('Beneficiary/Terminal not safe')
            logger.addLog('--END--')

            return await returnResponse(data, '10', ruleDescs, (2, categorization), 0, logger, afterEvalSD[3])
        if ActivityMonitoring == 1:
            categorization = categorization if priority[categorization] > priority.get('Medium', 0) else 'low'
            ruleDescs.append({'condition': f"ActivityMonitoring_{ActivityParameter}", 'decision': 'SUSPICIOUS'})

            # logger.addLog((ruleDescs))
            # logger.addLog((ruleDescs))
            flagReason = ("1", '10')


        else:
            ruleDescs.append({'condition': f"Activity Monitoring done", 'decision': 'ALLOWED'})

        ben = await beneficiaryPossibility(scoringData[4], 1200)

        # logger.addLog((ruleDescs))
        # print(ruleDescs)
        # ###print(ben)

        # add Cluster anomaly detection for finding anamoly from normal group behaviour, if there is score based on distance.
        logger.addLog('--Customer Profile check START--')
        Amount = float(str(data['txnamount']).strip().lstrip('0'))  # v
        Time = pd.to_datetime(data['txndatetime']).strftime('%Y-%m-%d %H:%M:%S')  # v
        amt_tasks = [
            _deviation_amt(afterEvalSD[5], Amount),
            _deviation_amt(afterEvalSD[6], Amount),
            _deviation_amt(afterEvalSD[7], Amount),
            _deviation_amt(afterEvalSD[8], Amount),
            _deviation_amt(afterEvalSD[9], Amount),
            _deviation_amt(afterEvalSD[10], Amount)
        ]
        h = pd.to_datetime(Time).hour

        time_tasks = [
            _deviation_time(afterEvalSD[5], h),
            _deviation_time(afterEvalSD[6], h),
            _deviation_time(afterEvalSD[7], h),
            _deviation_time(afterEvalSD[8], h),
            _deviation_time(afterEvalSD[9], h),
            _deviation_time(afterEvalSD[10], h)
        ]
        amt_results = amt_tasks[:6]
        time_results = time_tasks[:6]
        amtScore = np.mean(100 - np.array(amt_results))
        amtScore = np.clip(amtScore, 0, 100)
        timeScore = np.mean(time_results)
        timeScore = np.clip(timeScore, 0, 100)
        ####print(amtScore, timeScore)
        score = np.mean([amtScore, timeScore])
        logger.addLog('vvv')
        logger.addLog(ruleDescs)
        logger.addLog('--Customer Profile check END--')
        countryScore = afterEvalSD[1]
        # print(countryScore, 'cs')

        # additional steps and loggers
        countryScore = countryScore[0][0]
        # mccp = mccProbability(rm.possiblemccDf, mcc, SenderAccount) / 1001
        if 1:
            # IMP
            # score += (mpper * score)
            kl = 1 + 1
            pass
        #############handle changes and DR config
        tdvals = [10, 25]
        # ###print(score)
        # print(score)
        score1 = score * (1 if countryScore >= 70 else 0.9 if 40 <= countryScore < 70 else 0.8)
        score2 = score * (1 if geo == 0 else 0.9)
        # print(score)
        # print(amt_results, time_results)
        # print(ruleDescs,'111')

        result = 0 if score > float(tdvals[1]) else 1 if tdvals[0] < score <= float(tdvals[1]) else 2
        if result in [1, 2]:
            categorization = categorization if priority[categorization] > priority.get('medium', 0) else 'medium'
        if flag == "1" and result in [0, 1]:
            # print(ruleDescs,'2222')
            return await returnResponse(data, rId if flag == "1" else '104' if result == 1 else '00', ruleDescs,
                                        (result if flag != "1" else int(flag), categorization),
                                        float(score) if score < 70 else 50.0,
                                        logger,
                                        valT0=afterEvalSD[3])
        pass
        if score < tdvals[0]:
            # print(ruleDescs, '3333')
            ruleDescs.append({'condition': 'Normal Deviation', 'decision': 'NOT ALLOWED'})
            # print(ruleDescs, '3333.1')
        # logger.addLog((ruleDescs))
        logger.addLog('--END--')

        # print(ruleDescs, '4444')
        return await returnResponse(data, '104' if score <= tdvals[0] else '104' if score <= tdvals[1] else '00',
                                    ruleDescs, (result, categorization), float(score), logger,
                                    valT0=afterEvalSD[3])



    except Exception as e:
        # print(e)
        last_trace = traceback.extract_tb(e.__traceback__)[-1]
        error_message = f"File: {last_trace.filename} | Line: {last_trace.lineno} | Function: {last_trace.name}"
        traceback.print_exc()
        print(error_message)
        logger.addLog('ERROR')
        logger.addLog(f"Exception: {str(e)}\nTraceback: {traceback.format_exc()}")

        return await returnResponse(data, '100', 'Something went wrong', (5, None), 0, logger)


# improve response speed, handle all cases of failure and proper responses in case of exceptions.
@app.post('/hitFRMS')
async def process_transaction(request: TransactionRequest):
    try:
        # license_check = lisencevalidate(FRMSConfig['licenseFilePath'])

        # if license_check["status"] != 1:
            # return license_check['message']

        loggerObj = FRMSLogger(FRMSConfig['logEndpoint'])
        # print(";;;")
        # print(loggerObj)
        loggerObj.addLog(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')} --START--")
        encrypted_session_key = request.encryptedSessionKey
        iv = request.iv
        encrypted_payload = request.encryptedTxnDetails
        if not encrypted_payload or not iv or not encrypted_session_key:
            loggerObj.addLog('Invalid Request, Missing payload/IV/sessionkey')
            loggerObj.pushLog()
            return 'Invalid Request, Missing payload/IV/sessionkey'
        txnDetails = json.loads(decrypt_payload(encrypted_session_key, iv, encrypted_payload, private_key_pem))
        loggerObj.addLog('Decryption Successful')
        # loggerObj.addLog(f'Ref{txnDetails["txnReferenceNumber"]}')
        loggerObj.addLog((txnDetails))
        # print(str(txnDetails))
        return await scorer(txnDetails, loggerObj)
    except Exception as e:
        # print(e)
        loggerObj.addLog((e))
        loggerObj.pushLog()
        traceback.print_exc()


class CacheUpdaterRequest(BaseModel):
    obj: str
    rowvals: list | None = None
    Ckeycols: list | None = None
    wherevals: list | None = None
    wherecols: list | None = None
    operation: str


@app.post("/cacheupdater")
async def cache_updater(request: CacheUpdaterRequest):
    tbl = request.obj
    rowvals = request.rowvals
    Ckeycols = request.Ckeycols
    wherevals = request.wherevals
    wherecols = request.wherecols
    oper = request.operation
    client = client_pool.get_client()

    if oper == 'insert':
        Ckeycols_str = ', '.join(Ckeycols)
        placeholderstr = ', '.join(['?'] * len(rowvals))
        query = f"INSERT INTO {tbl} ({Ckeycols_str}) VALUES ({placeholderstr})"
        tupvals = tuple(rowvals)
        # print(query, tupvals)  # Debug
        client.sql(query, query_args=tupvals)
        return {"message": f"Executed: {query} with values {tupvals}"}

    elif oper == 'update':
        if not wherecols or not wherevals:
            raise HTTPException(status_code=400, detail="WHERE clause details are required for update operation")

        set_clause = ', '.join([f"{col} = ?" for col in Ckeycols])
        where_clause = ' AND '.join([f"{col} = ?" for col in wherecols])
        query = f"UPDATE {tbl} SET {set_clause} WHERE {where_clause}"
        tupvals = tuple(rowvals) + tuple(wherevals)
        # print(query, tupvals)  # Debug
        client.sql(query, query_args=tupvals)
        return {"message": "Update successful"}

    elif oper == 'delete':
        if not wherecols or not wherevals:
            raise HTTPException(status_code=400, detail="WHERE clause details are required for delete operation")

        where_clause = ' AND '.join([f"{col} = ?" for col in wherecols])
        query = f"DELETE FROM {tbl} WHERE {where_clause}"
        tupvals = tuple(wherevals)
        # print(query, tupvals)  # Debug
        client.sql(query, query_args=tupvals)
        return {"message": "Delete successful"}

    elif oper == 'toggle':
        if not wherecols or not wherevals:
            raise HTTPException(status_code=400, detail="WHERE clause details are required for toggle operation")

        set_clause = ', '.join([f"{col} = ?" for col in Ckeycols])
        where_clause = ' AND '.join([f"{col} = ?" for col in wherecols])
        query = f"UPDATE {tbl} SET {set_clause} WHERE {where_clause}"
        tupvals = tuple(rowvals) + tuple(wherevals)
        # print(query, tupvals)  # Debug
        client.sql(query, query_args=tupvals)
        return {"message": "Toggle successful"}

    else:
        raise HTTPException(status_code=400, detail="Invalid operation")


async def updateTxn(data, logger):
    logger.addLog('Updating Transaction')
    client = client_pool.get_client()
    txn_ref = data.get('txnreferencenumber')  # v
    client_id = data.get('clientid')
    txn_dt = data.get('txndatetime')  # v
    txn_amt = data.get('txnamount')  # v
    is_reversal = str(data.get('isreversal')).lower() == 'true'  # v
    txn_status = data.get('transactionstatus')  # v
    if (txn_status == 'FAILURE' and not is_reversal) or (txn_status == 'SUCCESSFUL' and is_reversal):
        payload = {
            "obj": f"eFRMSTransactions_{data.get('clientid')}",
            "rowvals": [f'{"Reversal" if is_reversal else "Failure"}'],
            "Ckeycols": ['status'],
            "wherevals": [txn_ref, client_id],
            "wherecols": ['txnReferenceNumber', 'clientid'],
            "operation": "update"
        }

        url = FRMSConfig['DataRelayerURL']

        try:
            requests.post(url, json={"val": json.dumps(payload, default=bytes_serializer)},
                          headers={'Content-Type': 'application/json'})
        except Exception as e:
            logger.addLog(f"DataRelay Failed: {e}")
            logger.addLog((payload))
        logger.addLog(f'Transaction Updated: {"Reversal" if is_reversal else "Failure"}')

        result = list(client.sql(
            f"SELECT txnDateTime, txnAmount FROM eFRMSTransactions_{data.get('clientid')} WHERE txnReferenceNumber = ? AND clientid = ?",
            query_args=[txn_ref, client_id]
        ))
        if result:

            txn_dt, txn_amt = result[0]
            if isinstance(txn_dt, str):
                txn_dt = datetime.strptime(txn_dt, "%Y-%m-%d %H:%M:%S.%f")
        else:
            logger.addLog('Transaction not found in ignite, routing to SQL')
            # add SQL logic coonection and similar queries
            conn = pyodbc.connect(decryptData(FRMSConfig['connStrDB']))
            cursor = conn.cursor()
            cursor.execute(
                "SELECT txnDateTime, txnAmount FROM efrmstransactions_{data.get('clientid')} WHERE txnReferenceNumber = ? AND clientid = ?",
                (txn_ref, client_id))
            result = cursor.fetchone()
            if result:
                txn_dt, txn_amt = result
                if isinstance(txn_dt, str):
                    txn_dt = datetime.strptime(txn_dt, "%Y-%m-%d %H:%M:%S.%f")

        if txn_dt and txn_amt is not None:
            pval = (datetime.now() - txn_dt).days
            args = [data.get('channel'), encryptData(data.get('remitteraccount')), data.get('clientid')]  # v

            result = list(client.sql(
                f"""SELECT T{pval} FROM prevHistoryTable_{'E' if ord(data['customerid'][-1]) % 2 == 0 else 'O'}_{data.get("clientid")} WHERE channel = ? AND CIF = ? AND bankid = ?""",
                query_args=args
            ))
            if result and result[0][0]:
                try:
                    count, amount = ast.literal_eval(result[0][0])
                    count = max(0, count - 1)
                    amount = max(0.0, amount - float(txn_amt))

                    new_val = f"({count},{amount})"
                    payload = {
                        "obj": f"prevHistoryTable_{'E' if ord(data.get('customerid')[-1]) % 2 == 0 else 'O'}_{data.get('clientid')}",
                        "rowvals": [new_val],
                        "Ckeycols": [f'T{pval}'],
                        "wherevals": args,
                        # Ensure wherevals contain native Python types
                        "wherecols": ['channel', 'CIF', 'bankid'],
                        "operation": "update"
                    }

                    url = FRMSConfig['DataRelayerURL']

                    try:
                        requests.post(url, json={"val": json.dumps(payload, default=bytes_serializer)},
                                      headers={'Content-Type': 'application/json'})
                    except Exception as e:
                        logger.addLog(f"DataRelay Failed: {e}")
                        logger.addLog((payload))
                    logger.addLog(f'updated prevHistoryTable_{data.get("clientid")} successfully')
                except Exception as e:
                    logger.addLog('Failed to update PrevHistory')
                    logger.addLog((e))
                    pass

@app.get("/health")
def health():
    return "OK"

@app.post("/responseUpdateFRMS")
async def responseUpdate(request: TransactionRequest):
    try:
        loggerObj = FRMSLogger(FRMSConfig['logEndpoint'])
        loggerObj.addLog(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')} --START--")
        encrypted_session_key = request.encryptedSessionKey
        iv = request.iv
        encrypted_payload = request.encryptedTxnDetails
        if not encrypted_payload or not iv or not encrypted_session_key:
            loggerObj.addLog('Invalid Request, Missing payload/IV/sessionkey')
            loggerObj.pushLog()
            return 'Invalid Request, Missing payload/IV/sessionkey'
        txnDetails = json.loads(decrypt_payload(encrypted_session_key, iv, encrypted_payload, private_key_pem))
        loggerObj.addLog('Decryption Successful')
        loggerObj.addLog(f'Ref{txnDetails["txnReferenceNumber"]}')
        loggerObj.addLog((txnDetails))
        await updateTxn(txnDetails, loggerObj)
    except Exception as e:
        # print(e)
        loggerObj.addLog((e))
        loggerObj.pushLog()
        traceback.print_exc()



if __name__ == '__main__':
    import uvicorn

    uvicorn.run("EbixFRMS_API:app", host=FRMSConfig["API_Host_IP"], port=int(FRMSConfig["API_PORT"]),
                workers=int(FRMSConfig["API_WORKERS"]))