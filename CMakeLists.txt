cmake_minimum_required(VERSION 3.14)

project(pcapReader LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(pcapReader
  main.cpp
  src/ownpcapreader.cpp
  include/ownpcapreader.h
  src/readAndWrite.cpp
  include/readAndWrite.h
)

add_executable(tests 
src/tests.cpp
src/ownpcapreader.cpp
include/ownpcapreader.h
src/readAndWrite.cpp
include/readAndWrite.h
)

enable_testing()
add_test(NAME UnitTests COMMAND tests)