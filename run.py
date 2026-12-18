import sys
if sys.version_info < (3,11):
    raise SystemExit('Please install Python 3.11 or newer.')
import uvicorn
from siem.app import create_app, credentials
if __name__ == '__main__':
    app=create_app()
    print('\nSIEM Dashboard: http://127.0.0.1:8000\n')
    print('Admin access key (paste into dashboard):\n'+credentials()['admin'])
    print('\nKeep this terminal open. Press Ctrl+C to stop.\n')
    uvicorn.run(app,host='127.0.0.1',port=8000,access_log=False)
