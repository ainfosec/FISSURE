"""Phase 5J regression: framework resource preparation happens inside super().__init__.

The normal plugin tests mock FISSURE's Operation base class. This test additionally
checks the actual lifecycle contract: resource_args must exist when the superclass
constructor runs, or two separate Alfa NICs both claim the generic /tmp/alfa.lock.
No RF, sudo, interface changes, or actual /tmp resource allocation occurs.
"""
from unittest import TestCase
from unittest.mock import patch

from test_phase1 import MockOperation, load_operation

RX = load_operation('rid_wifi_beacon_receive.py', 'rid_wifi_phase5j_rx')
TX = load_operation('rid_wifi_beacon_transmit.py', 'rid_wifi_phase5j_tx')


class Phase5JResourceInitializationTests(TestCase):
    RX_IFACE = 'wlx00c0caafc930'
    TX_IFACE = 'wlx00c0caafc91e'

    def _construct_with_framework_resource_probe(self, cls, iface):
        saved = MockOperation.__init__
        captured = []

        def framework_constructor(instance, *args, **kwargs):
            # FISSURE Operation.__init__ calls prepare_resources() here,
            # before returning to the subclass constructor.
            resource_args = getattr(instance, 'resource_args', None)
            if not isinstance(resource_args, dict):
                raise AssertionError('resource_args missing at superclass initialization')
            specification = instance.get_resources(**resource_args)
            captured.append(specification)
            saved(instance, *args, **kwargs)

        with patch.object(MockOperation, '__init__', framework_constructor):
            operation = cls(wifi_interface=iface)
        self.assertEqual(operation.resource_args, {'wifi_interface': iface})
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]['wifi']['type'], 'Alfa')
        self.assertEqual(captured[0]['wifi']['serial'], iface)
        self.assertTrue(captured[0]['wifi']['required'])
        return captured[0]

    def test_two_wifi_actions_reserve_different_hardware(self):
        receive = self._construct_with_framework_resource_probe(RX, self.RX_IFACE)
        transmit = self._construct_with_framework_resource_probe(TX, self.TX_IFACE)
        self.assertNotEqual(receive['wifi']['serial'], transmit['wifi']['serial'])

    def test_same_wifi_interface_uses_same_resource_identity(self):
        receive = self._construct_with_framework_resource_probe(RX, self.RX_IFACE)
        transmit = self._construct_with_framework_resource_probe(TX, self.RX_IFACE)
        key = lambda x: (x['wifi']['type'], x['wifi']['model'], x['wifi']['serial'])
        self.assertEqual(key(receive), key(transmit))

    def test_resource_names_nonempty_for_both_actions(self):
        for klass in (RX, TX):
            op = self._construct_with_framework_resource_probe(klass, self.TX_IFACE)
            self.assertNotEqual(op['wifi']['serial'], '')
