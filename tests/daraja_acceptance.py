#!/usr/bin/env python3
"""Runnable acceptance tests for the Daraja payment flow: python tests/daraja_acceptance.py"""

import asyncio
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TEMP_DIR = tempfile.TemporaryDirectory()
os.chdir(TEMP_DIR.name)
os.environ["DATABASE_URL"] = ""
os.environ["REQUIRE_POSTGRES"] = "0"

os.environ.update({
    "DARAJA_ENV": "sandbox",
    "DARAJA_CONSUMER_KEY": "fake-consumer-key",
    "DARAJA_CONSUMER_SECRET": "fake-consumer-secret",
    "DARAJA_SHORTCODE": "174379",
    "DARAJA_PASSKEY": "fake-passkey",
    "DARAJA_CALLBACK_SECRET": "fake-callback-secret-1234",
    "PUBLIC_BASE_URL": "https://example.test",
})

import app
from fastapi import HTTPException
from starlette.requests import Request


class FakeResponse:
    def __init__(self, data, status_code=200):
        self.data = data
        self.status_code = status_code

    def json(self):
        return self.data


class DarajaAcceptanceTests(unittest.TestCase):
    email = "client@example.com"
    event = {
        "event_id": "USD_NFP",
        "release_utc": "2026-12-01T13:30:00Z",
        "released": True,
        "decoded": True,
    }

    def setUp(self):
        app.limiter.clear("pay-start:" + self.email)
        app.DARAJA_ENV = "sandbox"
        app.DARAJA_BASE_URL = "https://sandbox.safaricom.co.ke"
        app.DARAJA_CONSUMER_KEY = "fake-consumer-key"
        app.DARAJA_CONSUMER_SECRET = "fake-consumer-secret"
        app.DARAJA_SHORTCODE = "174379"
        app.DARAJA_PASSKEY = "fake-passkey"
        app.DARAJA_TRANSACTION_TYPE = "CustomerPayBillOnline"
        app.DARAJA_CALLBACK_SECRET = "fake-callback-secret-1234"
        app.PUBLIC_BASE_URL = "https://example.test"
        app._DARAJA_TOKEN = None
        app._DARAJA_TOKEN_EXPIRES = 0
        self.original_events = app._read_events
        app._read_events = lambda cur, ph: {self.event["event_id"]: self.event}
        conn = app.get_db_conn()
        cur = conn.cursor()
        cur.execute("DELETE FROM site_settings")
        cur.execute("DELETE FROM users")
        cur.execute(
            "INSERT INTO users (full_name, email, whatsapp, password_hash, created_at, last_login) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("Client", self.email, "0712345678", "fake-hash", "2026-01-01", "2026-01-01"),
        )
        app._setting_set(conn, cur, app.PAY_CFG_KEY, {
            "enabled": True, "price_kes": 400, "free_first_event": False,
        }, 5000)
        conn.commit()
        cur.close()
        conn.close()
        self.stk_request = None
        self.query_response = {"ResultCode": "1001", "ResultDesc": "Request is being processed"}
        self.query_calls = 0

        def fake_get(url, **kwargs):
            self.assertIn("/oauth/v1/generate?grant_type=client_credentials", url)
            self.assertEqual(kwargs["auth"], ("fake-consumer-key", "fake-consumer-secret"))
            self.assertEqual(kwargs["timeout"], 15)
            return FakeResponse({"access_token": "fake-access-token"})

        def fake_post(url, **kwargs):
            self.assertEqual(kwargs["timeout"], 15)
            if url.endswith("/mpesa/stkpush/v1/processrequest"):
                self.stk_request = kwargs["json"]
                return FakeResponse({
                    "ResponseCode": "0",
                    "MerchantRequestID": "merchant-1",
                    "CheckoutRequestID": "checkout-1",
                })
            if url.endswith("/mpesa/stkpushquery/v1/query"):
                self.query_calls += 1
                if isinstance(self.query_response, Exception):
                    raise self.query_response
                return FakeResponse(self.query_response)
            self.fail("Unexpected Daraja request URL: " + url)

        self.get_patch = patch.object(app.requests, "get", side_effect=fake_get)
        self.post_patch = patch.object(app.requests, "post", side_effect=fake_post)
        self.get_patch.start()
        self.post_patch.start()
        self.addCleanup(self.get_patch.stop)
        self.addCleanup(self.post_patch.stop)
        self.addCleanup(setattr, app, "_read_events", self.original_events)

    def request(self):
        return Request({
            "type": "http",
            "method": "POST",
            "path": "/api/pay/start",
            "headers": [(b"host", b"example.test")],
            "query_string": b"",
            "server": ("example.test", 443),
            "scheme": "https",
            "client": ("127.0.0.1", 1),
            "root_path": "",
        })

    def start_payment(self, phone="0712345678"):
        return app.pay_start(app.PayStartReq(event_id="USD_NFP", phone=phone), self.request(), self.email)

    def payment_rows(self):
        conn = app.get_db_conn()
        cur = conn.cursor()
        payments = app._setting_get(cur, app.ph_for(conn), app.PAY_PAYMENTS_KEY) or {}
        cur.close()
        conn.close()
        return payments

    def grants(self):
        conn = app.get_db_conn()
        cur = conn.cursor()
        grants = app._grants_read(cur, app.ph_for(conn), self.email)
        cur.close()
        conn.close()
        return grants

    def test_payments_off_and_start_persists_pending_without_grant(self):
        conn = app.get_db_conn()
        cur = conn.cursor()
        app._setting_set(conn, cur, app.PAY_CFG_KEY, {
            "enabled": False, "price_kes": 400, "free_first_event": False,
        }, 5000)
        conn.commit()
        cur.close()
        conn.close()
        with self.assertRaises(HTTPException) as error:
            self.start_payment()
        self.assertEqual(error.exception.status_code, 400)
        conn = app.get_db_conn()
        cur = conn.cursor()
        app._setting_set(conn, cur, app.PAY_CFG_KEY, {
            "enabled": True, "price_kes": 400, "free_first_event": False,
        }, 5000)
        conn.commit()
        cur.close()
        conn.close()

        result = self.start_payment()
        self.assertTrue(result["pending"])
        self.assertEqual(len(result["reference"]), 12)
        record = self.payment_rows()[result["reference"]]
        self.assertEqual(record["status"], "PENDING")
        self.assertEqual(record["amount_kes"], 400)
        self.assertEqual(record["checkout_request_id"], "checkout-1")
        self.assertEqual(record["merchant_request_id"], "merchant-1")
        self.assertEqual(self.stk_request["Amount"], 400)
        self.assertEqual(self.stk_request["PartyA"], "254712345678")
        self.assertEqual(self.stk_request["PartyB"], "174379")
        self.assertEqual(self.stk_request["AccountReference"], result["reference"])
        self.assertLessEqual(len(self.stk_request["AccountReference"]), 12)
        self.assertFalse(self.grants())

    def test_phone_formats_and_rejections(self):
        for raw in ("0712345678", "0112345678", "+254712345678", "254712345678"):
            expected = "254112345678" if raw == "0112345678" else "254712345678"
            self.assertEqual(app._normalise_mpesa_phone(raw), expected)
        for raw in ("071234567", "0812345678", "254812345678", "hello"):
            with self.assertRaises(HTTPException) as error:
                app._normalise_mpesa_phone(raw)
            self.assertEqual(error.exception.status_code, 422)

    def test_admin_config_masks_callback_secret_and_requires_daraja(self):
        config = app.get_pay_config(self.request(), "admin@example.com")
        self.assertTrue(config["daraja_configured"])
        self.assertEqual(config["env"], "sandbox")
        self.assertTrue(config["callback_url"].endswith("********1234"))
        self.assertNotIn(app.DARAJA_CALLBACK_SECRET, config["callback_url"])
        app.DARAJA_PASSKEY = ""
        with self.assertRaises(HTTPException) as error:
            app.save_pay_config(
                app.PayConfigReq(enabled=True, price_kes=400, free_first_event=True),
                "admin@example.com",
            )
        self.assertEqual(error.exception.status_code, 400)
        app.DARAJA_PASSKEY = "fake-passkey"

    def test_access_token_refreshes_after_401(self):
        app._DARAJA_TOKEN = "expired-token"
        app._DARAJA_TOKEN_EXPIRES = 9999999999
        token_response = FakeResponse({"access_token": "fresh-token"})
        with patch.object(app.requests, "get", return_value=token_response) as oauth:
            with patch.object(app.requests, "post", side_effect=[
                FakeResponse({}, 401),
                FakeResponse({"ResponseCode": "0"}),
            ]) as post:
                response = app._daraja_request("/mpesa/stkpushquery/v1/query", {})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(oauth.call_count, 1)
        self.assertEqual(post.call_count, 2)
        self.assertEqual(post.call_args_list[0].kwargs["headers"]["Authorization"], "Bearer expired-token")
        self.assertEqual(post.call_args_list[1].kwargs["headers"]["Authorization"], "Bearer fresh-token")

    def test_callback_never_unlocks_without_provider_confirmation(self):
        self.start_payment()
        with self.assertRaises(HTTPException) as error:
            asyncio.run(app.mpesa_callback("wrong-secret", self.callback_request()))
        self.assertEqual(error.exception.status_code, 404)
        response = asyncio.run(app.mpesa_callback(
            app.DARAJA_CALLBACK_SECRET,
            self.callback_request({"ResultCode": 0, "Amount": 400}),
        ))
        self.assertEqual(response, {"ResultCode": 0, "ResultDesc": "Accepted"})
        self.assertFalse(self.grants())
        self.assertEqual(next(iter(self.payment_rows().values()))["status"], "PENDING")

    def test_confirmed_callback_uses_query_and_records_receipt(self):
        started = self.start_payment()
        self.query_response = {"ResultCode": "0", "ResultDesc": "Success"}
        response = asyncio.run(app.mpesa_callback(
            app.DARAJA_CALLBACK_SECRET,
            self.callback_request({"Amount": 400, "MpesaReceiptNumber": "RCP456"}),
        ))
        self.assertEqual(response, {"ResultCode": 0, "ResultDesc": "Accepted"})
        self.assertEqual(len(self.grants()), 1)
        self.assertEqual(self.payment_rows()[started["reference"]]["mpesa_receipt_number"], "RCP456")

    def callback_request(self, metadata=None):
        items = []
        if metadata:
            items = [{"Name": key, "Value": value} for key, value in metadata.items()]
        payload = {
            "Body": {
                "stkCallback": {
                    "CheckoutRequestID": "checkout-1",
                    "CallbackMetadata": {"Item": items},
                },
            },
        }
        raw = json.dumps(payload).encode()
        delivered = False

        async def receive():
            nonlocal delivered
            if delivered:
                return {"type": "http.disconnect"}
            delivered = True
            return {"type": "http.request", "body": raw, "more_body": False}

        return Request({
            "type": "http",
            "method": "POST",
            "path": "/api/mpesa/callback/fake-callback-secret-1234",
            "headers": [(b"content-type", b"application/json")],
            "query_string": b"",
            "server": ("example.test", 443),
            "scheme": "https",
            "client": ("127.0.0.1", 1),
            "root_path": "",
        }, receive=receive)

    def test_paid_query_unlocks_once_and_rejects_mismatched_amount(self):
        started = self.start_payment()
        self.query_response = {"ResultCode": "0", "ResultDesc": "Success"}
        result = app._fulfil_payment(started["reference"], callback_amount=400, callback_receipt="RCP123")
        self.assertEqual(result["status"], "SUCCESS")
        self.assertEqual(len(self.grants()), 1)
        record = self.payment_rows()[started["reference"]]
        self.assertEqual(record["mpesa_receipt_number"], "RCP123")
        calls_after_success = self.query_calls
        self.assertEqual(app._fulfil_payment(started["reference"])["status"], "SUCCESS")
        self.assertTrue(app.pay_check(app.PayCheckReq(event_id="USD_NFP"), self.email)["unlocked"])
        self.assertEqual(self.query_calls, calls_after_success)
        self.assertEqual(len(self.grants()), 1)

        conn = app.get_db_conn()
        cur = conn.cursor()
        app._setting_set(conn, cur, app.PAY_PAYMENTS_KEY, {}, app.PAY_STORE_CHARS)
        app._setting_set(conn, cur, f"pay_grants:{self.email}", {}, 200000)
        conn.commit()
        cur.close()
        conn.close()
        other = self.start_payment()
        self.assertEqual(
            app._fulfil_payment(other["reference"], callback_amount=300)["status"],
            "FAILED",
        )
        self.assertFalse(self.grants())

    def test_failure_codes_are_failed_and_network_errors_stay_pending(self):
        for code in ("1032", "1037", "2001", "1"):
            with self.subTest(code=code):
                conn = app.get_db_conn()
                cur = conn.cursor()
                app._setting_set(conn, cur, app.PAY_PAYMENTS_KEY, {}, app.PAY_STORE_CHARS)
                conn.commit()
                cur.close()
                conn.close()
                started = self.start_payment()
                description = "Request timed out while processing" if code == "1037" else "Payment failed"
                self.query_response = {"ResultCode": code, "ResultDesc": description}
                self.assertEqual(app._fulfil_payment(started["reference"])["status"], "FAILED")
                self.assertEqual(self.payment_rows()[started["reference"]]["status"], "FAILED")
        conn = app.get_db_conn()
        cur = conn.cursor()
        app._setting_set(conn, cur, app.PAY_PAYMENTS_KEY, {}, app.PAY_STORE_CHARS)
        conn.commit()
        cur.close()
        conn.close()
        started = self.start_payment()
        self.query_response = OSError("network unavailable")
        self.assertEqual(app._fulfil_payment(started["reference"])["status"], "PENDING")
        self.assertEqual(self.payment_rows()[started["reference"]]["status"], "PENDING")

    def test_free_grant_manual_approval_recheck_and_csv(self):
        conn = app.get_db_conn()
        cur = conn.cursor()
        app._setting_set(conn, cur, app.PAY_CFG_KEY, {
            "enabled": True, "price_kes": 400, "free_first_event": True,
        }, 5000)
        conn.commit()
        cur.close()
        conn.close()
        self.assertTrue(app._try_free_grant(self.email, self.event))
        self.assertEqual(next(iter(self.payment_rows().values()))["method"], "FREE")

        conn = app.get_db_conn()
        cur = conn.cursor()
        app._setting_set(conn, cur, app.PAY_PAYMENTS_KEY, {}, app.PAY_STORE_CHARS)
        app._setting_set(conn, cur, f"pay_grants:{self.email}", {}, 200000)
        conn.commit()
        cur.close()
        conn.close()
        app.approve_payment(app.PayApproveReq(email=self.email, event_id="USD_NFP"), "admin@example.com")
        self.assertEqual(next(iter(self.payment_rows().values()))["method"], "ADMIN")
        self.assertEqual(next(iter(self.grants().values()))["type"], "ADMIN")
        response = app.payments_csv("admin@example.com")
        self.assertIn("reference,email,event_id", response.body.decode())

        conn = app.get_db_conn()
        cur = conn.cursor()
        app._setting_set(conn, cur, app.PAY_CFG_KEY, {
            "enabled": True, "price_kes": 400, "free_first_event": False,
        }, 5000)
        app._setting_set(conn, cur, f"pay_grants:{self.email}", {}, 200000)
        app._setting_set(conn, cur, app.PAY_PAYMENTS_KEY, {}, app.PAY_STORE_CHARS)
        conn.commit()
        cur.close()
        conn.close()
        self.start_payment()
        self.query_response = {"ResultCode": "0", "ResultDesc": "Success"}
        recheck = app.recheck_payments("admin@example.com")
        self.assertEqual(recheck["checked"], 1)
        self.assertEqual(recheck["unlocked"], 1)
        self.assertEqual(len(self.grants()), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
