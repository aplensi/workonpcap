#include <iostream>
#include "../include/ownpcapreader.h"
#include "../include/readAndWrite.h"

#define ASSERT_EQ(actual, expected) \
    if ((actual) != (expected)) { \
        std::cerr << "FAIL: " << __FUNCTION__ \
                  << " | " << #actual << " != " << #expected \
                  << " (" << actual << " != " << expected << ")\n"; \
        return false; \
    }

int main(){

    std::cout << "тесты." << std::endl;

    return 0;
}