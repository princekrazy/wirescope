# CMake generated Testfile for 
# Source directory: C:/Users/Prince/wirescope
# Build directory: C:/Users/Prince/wirescope/build
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
if(CTEST_CONFIGURATION_TYPE MATCHES "^([Dd][Ee][Bb][Uu][Gg])$")
  add_test("WireScopePacketTests" "C:/Users/Prince/wirescope/build/Debug/wirescope_tests.exe")
  set_tests_properties("WireScopePacketTests" PROPERTIES  _BACKTRACE_TRIPLES "C:/Users/Prince/wirescope/CMakeLists.txt;85;add_test;C:/Users/Prince/wirescope/CMakeLists.txt;0;")
elseif(CTEST_CONFIGURATION_TYPE MATCHES "^([Rr][Ee][Ll][Ee][Aa][Ss][Ee])$")
  add_test("WireScopePacketTests" "C:/Users/Prince/wirescope/build/Release/wirescope_tests.exe")
  set_tests_properties("WireScopePacketTests" PROPERTIES  _BACKTRACE_TRIPLES "C:/Users/Prince/wirescope/CMakeLists.txt;85;add_test;C:/Users/Prince/wirescope/CMakeLists.txt;0;")
elseif(CTEST_CONFIGURATION_TYPE MATCHES "^([Mm][Ii][Nn][Ss][Ii][Zz][Ee][Rr][Ee][Ll])$")
  add_test("WireScopePacketTests" "C:/Users/Prince/wirescope/build/MinSizeRel/wirescope_tests.exe")
  set_tests_properties("WireScopePacketTests" PROPERTIES  _BACKTRACE_TRIPLES "C:/Users/Prince/wirescope/CMakeLists.txt;85;add_test;C:/Users/Prince/wirescope/CMakeLists.txt;0;")
elseif(CTEST_CONFIGURATION_TYPE MATCHES "^([Rr][Ee][Ll][Ww][Ii][Tt][Hh][Dd][Ee][Bb][Ii][Nn][Ff][Oo])$")
  add_test("WireScopePacketTests" "C:/Users/Prince/wirescope/build/RelWithDebInfo/wirescope_tests.exe")
  set_tests_properties("WireScopePacketTests" PROPERTIES  _BACKTRACE_TRIPLES "C:/Users/Prince/wirescope/CMakeLists.txt;85;add_test;C:/Users/Prince/wirescope/CMakeLists.txt;0;")
else()
  add_test("WireScopePacketTests" NOT_AVAILABLE)
endif()
