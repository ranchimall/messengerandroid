package com.ranchimall.peercloud

/**
 * The JNI entry point into the embedded Node.js runtime.
 *
 * nodejs-mobile only supports a single Node instance per process and cannot
 * restart it after it exits, so callers must guard against starting it twice.
 */
object NodeBridge {
    init {
        // libnative-lib links against libnode; load node first for a clear error
        // if the ABI-specific binary is missing.
        System.loadLibrary("node")
        System.loadLibrary("native-lib")
    }

    /**
     * Promote libnode.so into the process-global symbol scope. The npm native
     * prebuilds (udx-native, sodium-native, ...) are built for desktop Node and
     * do not link libnode.so; they expect napi_* to be globally visible. Without
     * this, dlopen fails with: cannot locate symbol "napi_create_uint32".
     */
    external fun promoteLibNode(): Boolean

    external fun startNodeWithArguments(arguments: Array<String>): Int
}
