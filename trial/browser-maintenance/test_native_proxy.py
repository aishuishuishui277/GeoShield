"""Linux/Python transport regressions. This release has not executed these tests."""
import socket
import unittest
from unittest.mock import MagicMock, patch
import native_proxy as subject


class NativeBindingTests(unittest.TestCase):
    def test_binds_family_device_and_source(self):
        for version, address, family in [(4, '192.0.2.2', socket.AF_INET),
                                         (6, '2001:db8::2', socket.AF_INET6)]:
            with patch.object(subject.socket, 'socket') as factory:
                sock = factory.return_value
                result = subject.bound_socket(dict(family=version, source=address, interface='eth0'), socket.SOCK_STREAM)
                factory.assert_called_once_with(family, socket.SOCK_STREAM)
                sock.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'eth0\0')
                sock.bind.assert_called_once_with((address, 0))
                self.assertIs(result, sock)

    def test_bind_failure_closes_socket_without_default_fallback(self):
        with patch.object(subject.socket, 'socket') as factory:
            factory.return_value.bind.side_effect = OSError('fixture missing address')
            with self.assertRaisesRegex(OSError, 'missing address'):
                subject.bound_socket(dict(family=6, source='2001:db8::2', interface='eth0'), socket.SOCK_STREAM)
            factory.return_value.close.assert_called_once()

    def test_foreign_literal_and_dns_family_rejected(self):
        config = dict(family=6, source='2001:db8::2', interface='eth0', dns='1.1.1.1')
        with self.assertRaisesRegex(ValueError, 'destination family'):
            subject.resolve('192.0.2.2', config)
        with self.assertRaisesRegex(ValueError, 'DNS family'):
            subject.resolve('example.com', config)

    def test_truncated_dns_uses_bound_tcp(self):
        config = dict(family=6, source='2001:db8::2', interface='eth0', dns='2606:4700:4700::1111')
        udp = MagicMock(); udp.flags = subject.dns.flags.TC
        tcp = MagicMock(); tcp.answer = []
        with patch.object(subject, 'bound_socket') as bound, patch.object(subject.dns.query, 'udp', return_value=udp), \
             patch.object(subject.dns.query, 'tcp', return_value=tcp) as query:
            self.assertEqual(subject.resolve('example.com', config), [])
            self.assertEqual(bound.call_args_list[1].args, (config, socket.SOCK_STREAM))
            query.assert_called_once()


if __name__ == '__main__':
    unittest.main()
