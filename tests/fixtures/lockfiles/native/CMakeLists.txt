cmake_minimum_required(VERSION 3.20)
project(native C)
find_package(OpenSSL 3.0 REQUIRED)
pkg_check_modules(SODIUM REQUIRED libsodium>=1.0.18)
