#include <jni.h>
#include <node.h>

#include <android/log.h>
#include <dlfcn.h>
#include <pthread.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

const char *ADBTAG = "NODEJS-MOBILE";

int pipe_stdout[2];
int pipe_stderr[2];
pthread_t thread_stdout;
pthread_t thread_stderr;

void *thread_stderr_func(void *) {
    ssize_t size;
    char buf[2048];
    while ((size = read(pipe_stderr[0], buf, sizeof(buf) - 1)) > 0) {
        if (buf[size - 1] == '\n') --size;
        buf[size] = 0;
        __android_log_write(ANDROID_LOG_ERROR, ADBTAG, buf);
    }
    return nullptr;
}

void *thread_stdout_func(void *) {
    ssize_t size;
    char buf[2048];
    while ((size = read(pipe_stdout[0], buf, sizeof(buf) - 1)) > 0) {
        if (buf[size - 1] == '\n') --size;
        buf[size] = 0;
        __android_log_write(ANDROID_LOG_INFO, ADBTAG, buf);
    }
    return nullptr;
}

int start_redirecting_stdout_stderr() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    if (pipe(pipe_stdout) != 0) return -1;
    dup2(pipe_stdout[1], STDOUT_FILENO);

    setvbuf(stderr, nullptr, _IONBF, 0);
    if (pipe(pipe_stderr) != 0) return -1;
    dup2(pipe_stderr[1], STDERR_FILENO);

    if (pthread_create(&thread_stdout, nullptr, thread_stdout_func, nullptr) == -1) return -1;
    pthread_detach(thread_stdout);

    if (pthread_create(&thread_stderr, nullptr, thread_stderr_func, nullptr) == -1) return -1;
    pthread_detach(thread_stderr);

    return 0;
}

}  // namespace

/**
 * Kotlin: com.ranchimall.peercloud.NodeBridge.promoteLibNode()
 *
 * Java's System.loadLibrary loads libnode.so with local scope. Native addons
 * loaded later by Node's process.dlopen resolve napi_* from the global scope,
 * so promote the already-loaded library with RTLD_GLOBAL.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_ranchimall_peercloud_NodeBridge_promoteLibNode(JNIEnv *, jobject) {
    void *handle = dlopen("libnode.so", RTLD_NOW | RTLD_GLOBAL);
    if (handle == nullptr) {
        __android_log_print(ANDROID_LOG_ERROR, ADBTAG,
                            "libnode global promote failed: %s", dlerror());
        return JNI_FALSE;
    }
    __android_log_print(ANDROID_LOG_INFO, ADBTAG, "libnode promoted to global scope");
    return JNI_TRUE;
}

/**
 * Kotlin: com.ranchimall.peercloud.NodeBridge.startNodeWithArguments(Array<String>)
 *
 * libuv wants argv in one contiguous block, so materialise all Java strings
 * first, then lay them out in a single buffer. Node runs until it exits; the
 * buffer stays alive for that whole call.
 */
extern "C" JNIEXPORT jint JNICALL
Java_com_ranchimall_peercloud_NodeBridge_startNodeWithArguments(
    JNIEnv *env,
    jobject /* this */,
    jobjectArray arguments
) {
    const jsize argc = env->GetArrayLength(arguments);

    std::vector<std::string> strings(static_cast<size_t>(argc));
    size_t total = 0;

    for (jsize i = 0; i < argc; ++i) {
        auto jstr = static_cast<jstring>(env->GetObjectArrayElement(arguments, i));
        const char *utf = env->GetStringUTFChars(jstr, nullptr);
        if (utf == nullptr) {
            env->DeleteLocalRef(jstr);
            return 1;
        }

        strings[i] = utf;
        env->ReleaseStringUTFChars(jstr, utf);
        env->DeleteLocalRef(jstr);
        total += strings[i].size() + 1;
    }

    std::vector<char> buffer;
    buffer.reserve(total);

    for (const auto &s : strings) {
        buffer.insert(buffer.end(), s.begin(), s.end());
        buffer.push_back('\0');
    }

    std::vector<char *> argv(static_cast<size_t>(argc));
    size_t offset = 0;
    for (jsize i = 0; i < argc; ++i) {
        argv[i] = buffer.data() + offset;
        offset += strings[i].size() + 1;
    }

    if (start_redirecting_stdout_stderr() == -1) {
        __android_log_write(ANDROID_LOG_ERROR, ADBTAG, "Could not redirect stdout/stderr to logcat.");
    }

    return static_cast<jint>(node::Start(argc, argv.data()));
}
