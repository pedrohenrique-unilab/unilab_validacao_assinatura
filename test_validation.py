import unittest
from pathlib import Path
from types import SimpleNamespace

import main


class ValidationTests(unittest.TestCase):
    def test_official_govbr_chain(self):
        material = main.carregar_material_confianca_()
        roots = [c for c in material['trust_roots'] if c.sha256.hex() == main.GOVBR_ROOT_SHA256]
        self.assertEqual(len(roots), 1)
        self.assertEqual(main.classificar_certificado_(roots[0], Path(main.GOVBR_ROOT_FILE))[0], 'trust_root')
        icp = next(c for c in material['trust_roots'] if c.sha256.hex() != main.GOVBR_ROOT_SHA256)
        self.assertEqual(main.classificar_certificado_(icp, Path(main.GOVBR_ROOT_FILE))[0], 'ignored_untrusted_root')

    def test_incomplete_is_not_invalid(self):
        status = SimpleNamespace(intact=True, valid=True, validation_path=None,
                                 trust_problem_indic='NO_CERTIFICATE_CHAIN_FOUND', revoked=False,
                                 docmdp_ok=True, bottom_line=False)
        self.assertEqual(main.classificar_validacao_(status, {})[0], 'inconclusive')
        status.intact = False
        self.assertEqual(main.classificar_validacao_(status, {})[0], 'invalid')
        status.intact = True
        status.revoked = True
        self.assertEqual(main.classificar_validacao_(status, {})[0], 'invalid')


if __name__ == '__main__':
    unittest.main()
