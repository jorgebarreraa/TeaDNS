project(TeaDNS-Parser)

add_library(teadns__parser INTERFACE)
target_sources(teadns__parser INTERFACE src/parser.cpp src/types.cpp src/builder.cpp)
target_include_directories(teadns__parser INTERFACE include)

add_library(teadns::parser ALIAS teadns__parser)