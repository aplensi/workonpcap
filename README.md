# Building the project:
### Debian/Ubuntu:
1. sudo apt update
2. sudo apt install cmake
3. sudo apt install g++
4. sudo apt install ninja-build
5. -go to the project directory 
6. mkdir build
7. cd build
8. cmake --preset GCC
9. cmake --build --preset GCC --config Release
10. -move all files from testFiles to the "build" folder

### Windows (MSVC 120):
1. -Install CMake 3.28.0
2. -Install VS 2013
3. -add paths to system variables
4. -go to the project directory 
5. mkdir build
6. cd build
7. cmake --preset vs2013
8. cmake --build --preset vs2013 --config Release
9. -move all files from testFiles to the "build" folder