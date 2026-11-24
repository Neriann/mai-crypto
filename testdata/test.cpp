#include <bits/stdc++.h>

using namespace std;

class Solution {
public:
    struct Res { long long best, prefBest, sufBest, total; };

    Res solve(vector<int>& nums, int l, int r) {
        if (r - l == 1) {
            return {nums[l], nums[l], nums[l], nums[l]};
        }
        int mid = l + (r - l) / 2;
        Res L = solve(nums, l, mid);
        Res R = solve(nums, mid, r);

        Res res;
        res.total = L.total + R.total;
        res.prefBest = max(L.prefBest, L.total + R.prefBest);
        res.sufBest  = max(R.sufBest, R.total + L.sufBest);
        res.best = max({L.best, R.best, L.sufBest + R.prefBest});
        return res;
    }

    int maxSubArray(vector<int>& nums) {
        return solve(nums, 0, nums.size()).best;
    }
};

int main() {
    vector<int> in = {-2,1,-3,4,-1,2,1,-5,4};
    cout << Solution().maxSubArray(in);
}