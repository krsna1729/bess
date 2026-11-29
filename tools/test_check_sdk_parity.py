# SPDX-License-Identifier: BSD-3-Clause
import unittest

from check_sdk_parity import violations


class SDKParityTest(unittest.TestCase):
    def check(self, row, *, extra_go=(), rpcs=("Control.Read",), steps=("read",)):
        return list(violations(row, ({"Client.Read"}, {"Client.Read", *extra_go}, {"Client.read"}),
                               set(), set(rpcs), set(steps)))

    def test_a_new_rpc_needs_a_decision(self):
        errors = self.check("Control.Read|Client.Read|Client.Read|Client.read|read|",
                            rpcs=("Control.Read", "Admin.New"))
        self.assertEqual(["RPC Admin.New has no parity decision"], errors)

    def test_a_one_sdk_addition_needs_peers_or_an_explicit_exemption(self):
        row = "Control.Read|Client.Read|Client.Read|Client.read|read|"
        self.assertIn("Go Client.New has no parity decision", self.check(row, extra_go=("Client.New",)))
        row += "\nsdk.new|-|Client.New|-||"
        self.assertIn("sdk.new: justify each SDK exemption or absence of a shared step",
                      self.check(row, extra_go=("Client.New",)))
        self.assertEqual([], self.check(row + "The borrowed Go stub exposes its underlying channel.",
                                        extra_go=("Client.New",)))

    def test_a_capability_without_a_shared_step_needs_a_justification(self):
        self.assertEqual(["Control.Read: justify each SDK exemption or absence of a shared step"],
                         self.check("Control.Read|Client.Read|Client.Read|Client.read||"))

    def test_removing_a_shared_case_or_method_fails(self):
        self.assertEqual(["Control.Read: no shared conformance step 'read'"],
                         self.check("Control.Read|Client.Read|Client.Read|Client.read|read|", steps=()))
        self.assertIn("Control.Read: missing Python entry point Client.absent",
                      self.check("Control.Read|Client.Read|Client.Read|Client.absent|read|"))


if __name__ == "__main__":
    unittest.main()
