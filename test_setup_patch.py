import unittest
from unittest.mock import patch

class MyObj:
    def foo(self):
        pass

class MyTest(unittest.TestCase):
    def setUp(self):
        self.obj = MyObj()
        self.obj.foo()
        
    @patch('__main__.MyObj.foo')
    def test_x(self, mock_foo):
        print("CALL COUNT:", mock_foo.call_count)

if __name__ == '__main__':
    unittest.main()
