# Lab Startup Folder

MineWatch monitors text files placed in this folder in addition to reading OS startup locations (read-only).

To test the startup persistence rule (+15) safely without touching the Windows Registry or system autostart:
1. Create a file such as `lab_startup/test_miner.txt` containing:
   `python lab_temp/temp_miner.py`
2. Run `python lab_temp/temp_miner.py` and observe the +15 startup score contribution in MineWatch.
3. Delete `lab_startup/test_miner.txt` after the test.
