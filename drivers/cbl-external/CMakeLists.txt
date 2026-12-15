set(cbl-external_target "${TF_PSA_CRYPTO_TARGET_PREFIX}cbl-external")
if (USE_STATIC_TF_PSA_CRYPTO_LIBRARY)
    set(cbl-external_static_target ${cbl-external_target})
endif()
set(target_libraries ${cbl-external_target})
if(USE_STATIC_TF_PSA_CRYPTO_LIBRARY AND USE_SHARED_TF_PSA_CRYPTO_LIBRARY)
    string(APPEND cbl-external_static_target "_static")
    list(APPEND target_libraries ${cbl-external_static_target})
endif()

foreach (target IN LISTS target_libraries)
    add_library(${target} OBJECT src/cbl_external_key.c)

    tf_psa_crypto_set_base_compile_options(${target})

    target_include_directories(${target}
      PUBLIC include
      PRIVATE ${PROJECT_BINARY_DIR}/include
              ${PROJECT_SOURCE_DIR}/include
              ${TF_PSA_CRYPTO_DRIVERS_INCLUDE_DIRS}
    )
    tf_psa_crypto_set_config_files_compile_definitions(${target})
endforeach(target)

if(USE_SHARED_TF_PSA_CRYPTO_LIBRARY)
    set_property(TARGET ${cbl-external_target} PROPERTY POSITION_INDEPENDENT_CODE ON)
endif(USE_SHARED_TF_PSA_CRYPTO_LIBRARY)
