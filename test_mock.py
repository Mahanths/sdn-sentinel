import unittest
from unittest.mock import patch, MagicMock

class MyClass:
    def request(self):
        print("Real request called")

class MyTest(unittest.TestCase):
    @patch('__main__.MyClass.request')
    def test_foo(self, mock_req):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_req.return_value = mock_resp
        
        obj = MyClass()
        obj.request()
        mock_req.assert_called()

if __name__ == '__main__':
    unittest.main()
