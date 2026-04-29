cmake_minimum_required(VERSION 3.26)

project(study_cuda_miner LANGUAGES C CXX CUDA)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT DEFINED CMAKE_CUDA_ARCHITECTURES)
  set(CMAKE_CUDA_ARCHITECTURES native)
endif()

find_package(CUDAToolkit REQUIRED)

if(MSVC)
  add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
  string(APPEND CMAKE_C_FLAGS_RELEASE " /O2 /DNDEBUG")
  string(APPEND CMAKE_CXX_FLAGS_RELEASE " /O2 /DNDEBUG")
  string(APPEND CMAKE_CUDA_FLAGS_RELEASE " -Xcompiler=\"/O2 /DNDEBUG\" -DNDEBUG")
endif()

set(ARGON2_GPU_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/third_party/argon2-gpu")
set(ARGON2_REF_ROOT "${ARGON2_GPU_ROOT}/ext/argon2")
set(JSON_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/third_party/json")

add_library(argon2_ref STATIC
  "${ARGON2_REF_ROOT}/lib/argon2.c"
  "${ARGON2_REF_ROOT}/lib/core.c"
  "${ARGON2_REF_ROOT}/lib/encoding.c"
  "${ARGON2_REF_ROOT}/lib/genkat.c"
  "${ARGON2_REF_ROOT}/lib/impl-select.c"
  "${ARGON2_REF_ROOT}/lib/thread.c"
  "${ARGON2_REF_ROOT}/lib/blake2/blake2.c"
  "${ARGON2_REF_ROOT}/arch/generic/lib/argon2-arch.c"
)
target_include_directories(argon2_ref
  PUBLIC
    "${ARGON2_REF_ROOT}/include"
  PRIVATE
    "${ARGON2_REF_ROOT}/lib"
    "${ARGON2_REF_ROOT}/lib/blake2"
    "${ARGON2_REF_ROOT}/arch/generic/lib"
)

add_library(argon2_gpu_common STATIC
  "${ARGON2_GPU_ROOT}/lib/argon2-gpu-common/argon2params.cpp"
  "${ARGON2_GPU_ROOT}/lib/argon2-gpu-common/blake2b.cpp"
)
target_include_directories(argon2_gpu_common
  PUBLIC
    "${ARGON2_GPU_ROOT}/include"
  PRIVATE
    "${ARGON2_GPU_ROOT}/include/argon2-gpu-common"
    "${ARGON2_GPU_ROOT}/lib/argon2-gpu-common"
)
target_compile_definitions(argon2_gpu_common PUBLIC HAVE_CUDA=1)

add_library(argon2_cuda STATIC
  "${ARGON2_GPU_ROOT}/lib/argon2-cuda/device.cpp"
  "${ARGON2_GPU_ROOT}/lib/argon2-cuda/globalcontext.cpp"
  "${ARGON2_GPU_ROOT}/lib/argon2-cuda/programcontext.cpp"
  "${ARGON2_GPU_ROOT}/lib/argon2-cuda/processingunit.cpp"
  "${ARGON2_GPU_ROOT}/lib/argon2-cuda/kernels.cu"
)
target_include_directories(argon2_cuda
  PUBLIC
    "${ARGON2_GPU_ROOT}/include"
  PRIVATE
    "${ARGON2_GPU_ROOT}/include/argon2-cuda"
    "${ARGON2_GPU_ROOT}/lib/argon2-cuda"
)
target_compile_definitions(argon2_cuda PUBLIC HAVE_CUDA=1)
set_target_properties(argon2_cuda PROPERTIES
  CUDA_SEPARABLE_COMPILATION ON
  CUDA_RUNTIME_LIBRARY Shared
)
target_link_libraries(argon2_cuda PUBLIC argon2_gpu_common CUDA::cudart)

add_executable(study_cuda_miner
  "${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp"
)
target_include_directories(study_cuda_miner PRIVATE
  "${JSON_ROOT}/single_include"
  "${ARGON2_GPU_ROOT}/include"
  "${ARGON2_REF_ROOT}/include"
)
target_compile_definitions(study_cuda_miner PRIVATE HAVE_CUDA=1)
target_link_libraries(study_cuda_miner PRIVATE
  argon2_cuda
  argon2_gpu_common
  argon2_ref
  winhttp
)

if(MSVC)
  target_compile_options(argon2_gpu_common PRIVATE /EHsc)
  target_compile_options(study_cuda_miner PRIVATE /EHsc)
endif()
